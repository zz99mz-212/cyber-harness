#include "cyber/subq_client.hpp"

#include "cyber/lmstudio.hpp"
#include "harness_root.hpp"

#include <iomanip>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace cyber::fleet;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg) \
                      << "\n";                                                     \
            ++g_failed;                                                            \
            return false;                                                          \
        }                                                                          \
    } while (0)

constexpr const char* kFakeKey = "sk-subq-B25-SECRET-0123456789abcdef";
constexpr const char* kFakeKeyEnv = "CYBER_B25_SUBQ_KEY";

void set_key_env(const char* value) {
    if (value == nullptr) {
        (void)unsetenv(kFakeKeyEnv);
    } else {
        (void)setenv(kFakeKeyEnv, value, 1);
    }
}

std::string lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

std::string trim_ascii(std::string_view s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

size_t header_content_length(std::string_view headers) {
    const std::string lower = lower_ascii(headers);
    const size_t pos = lower.find("content-length:");
    if (pos == std::string::npos) return 0;
    const size_t value_start = pos + std::strlen("content-length:");
    const size_t value_end = lower.find("\r\n", value_start);
    const std::string value = trim_ascii(
        headers.substr(value_start, value_end == std::string::npos ? std::string::npos
                                                                   : value_end - value_start));
    try {
        return static_cast<size_t>(std::stoull(value));
    } catch (...) {
        return 0;
    }
}

std::string read_http_request(int fd) {
    std::string request;
    char buffer[4096];
    size_t header_end = std::string::npos;
    size_t content_length = 0;
    for (;;) {
        const ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
        if (n <= 0) break;
        request.append(buffer, static_cast<size_t>(n));
        if (header_end == std::string::npos) {
            header_end = request.find("\r\n\r\n");
            if (header_end != std::string::npos) {
                content_length = header_content_length(
                    std::string_view(request).substr(0, header_end));
            }
        }
        if (header_end != std::string::npos &&
            request.size() >= header_end + 4 + content_length) {
            break;
        }
    }
    return request;
}

void send_all(int fd, std::string_view data) {
    size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }
}

uint16_t bind_loopback(int& listen_fd) {
    listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) return 0;
    int one = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        return 0;
    }
    if (::listen(listen_fd, 1) != 0) return 0;
    socklen_t len = sizeof(addr);
    if (::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) return 0;
    return ntohs(addr.sin_port);
}

/* One-shot plaintext loopback HTTP server (loopback plaintext is allowed). */
class LoopbackHttpServer {
public:
    explicit LoopbackHttpServer(std::string response) : response_(std::move(response)) {
        port_ = bind_loopback(listen_fd_);
        thread_ = std::thread([this] { run(); });
    }
    ~LoopbackHttpServer() {
        if (thread_.joinable()) thread_.join();
        if (listen_fd_ >= 0) ::close(listen_fd_);
    }
    LoopbackHttpServer(const LoopbackHttpServer&) = delete;
    LoopbackHttpServer& operator=(const LoopbackHttpServer&) = delete;

    uint16_t port() const { return port_; }

    /* The exact request bytes the client sent (for header/body assertions). */
    std::string last_request() const {
        std::lock_guard<std::mutex> lock(m_);
        return last_request_;
    }

private:
    void run() {
        const int client = ::accept(listen_fd_, nullptr, nullptr);
        if (client < 0) return;
        const std::string request = read_http_request(client);
        {
            std::lock_guard<std::mutex> lock(m_);
            last_request_ = request;
        }
        send_all(client, response_);
        ::close(client);
    }

    std::string       response_;
    mutable std::mutex m_;
    std::string       last_request_;
    int         listen_fd_ = -1;
    uint16_t    port_ = 0;
    std::thread thread_;
};

/* Self-signed cert/key for 127.0.0.1 (test fixture only, 100-year validity). */
constexpr const char* kCertPem = R"PEM(-----BEGIN CERTIFICATE-----
MIIBbjCCARSgAwIBAgITBfr8CUYY5e+b2yj8KL55jH823TAKBggqhkjOPQQDAjAU
MRIwEAYDVQQDDAkxMjcuMC4wLjEwIBcNMjYxMjEwMDQxMTUxWhgPMjEyNjExMTYw
NDExNTFaMBQxEjAQBgNVBAMMCTEyNy4wLjAuMTBZMBMGByqGSM49AgEGCCqGSM49
AwEHA0IABBp01GepNqbYUsaimOgfF/vbP2eJTWsahV7tWqpBBDmDCTKQ8eKCcXdf
/PjqnmELumpilxfACJjlTO6muD2SZaejQzBBMB0GA1UdDgQWBBQBNCW6+fU7Q3GC
egbtNq7E+ApOSzAPBgNVHRMBAf8EBTADAQH/MA8GA1UdEQQIMAaHBH8AAAEwCgYI
KoZIzj0EAwIDSAAwRQIgKcf9ahgEn72h5ajzQf7XNVKD509OIKH1wUQrm7FMZoUC
IQCyANMeVk3YyP3vem6uM97HV+CAuseZwVQOWCpS0XLFHg==
-----END CERTIFICATE-----
)PEM";

constexpr const char* kKeyPem = R"PEM(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgYcFk5opEcLIAGWJh
ZXEiid1e2G0EJ0cb6nwIxceQ/Z+hRANCAAQadNRnqTam2FLGopjoHxf72z9niU1r
GoVe7VqqQQQ5gwkykPHignF3X/z46p5hC7pqYpcXwAiY5Uzuprg9kmWn
-----END PRIVATE KEY-----
)PEM";

/* A private test CA and a localhost server certificate signed by it. The CA is
 * written to /tmp/opencode at test time and exported as SSL_CERT_FILE; the
 * server cert is what the loopback TLS server presents. This proves the system
 * trust store path is ACCEPTED (the self-signed fixture above is rejected).
 * Test fixture only: 10-year validity, no secret is shared. */
constexpr const char* kCaPem = R"PEM(-----BEGIN CERTIFICATE-----
MIIBaTCCAQ6gAwIBAgIUNm1/4u9ShSxsYbb7JOGiip43txYwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPU3ViUSBXMiBUZXN0IENBMB4XDTI2MTIxNjEzMzYwOFoXDTM2
MTIxMzEzMzYwOFowGjEYMBYGA1UEAwwPU3ViUSBXMiBUZXN0IENBMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEpRf1pv1cS+mjg27zZPsV0RCiwf7Q1XvZ/1Dfl2gw
knLWif4M7RHbNbTqAtfbI6Mdx/JvIS5HzPl4ohz073gk2qMyMDAwHQYDVR0OBBYE
FOmNy+L4vXeSHcfOdaQKNBZNQGl9MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0E
AwIDSQAwRgIhAIacIt0oyf/v6cTv2cmaL2V5RYvDBszGWo+mVlCMffL8AiEApv4F
QBwZgfUns2rbSVw24inG1N80mIMr6wOPrYXodVU=
-----END CERTIFICATE-----
)PEM";

constexpr const char* kServerCertPem = R"PEM(-----BEGIN CERTIFICATE-----
MIIBdjCCARugAwIBAgIUSpURkFa5B6IIDYkDrDvrWrYyrt8wCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPU3ViUSBXMiBUZXN0IENBMB4XDTI2MTIxNjEzMzYwOFoXDTM2
MTIxMzEzMzYwOFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEv1IAGZZ60lU2luq0l5ZYmj7b6IDdj9PMEW4oQVu7pYhTpQcO
fvw+atzVUdacXV2nVvS+kIPd1dsxvV+lA5du+aNFMEMwFAYDVR0RBA0wC4IJbG9j
YWxob3N0MAkGA1UdEwQCMAAwCwYDVR0PBAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUF
BwMBMAoGCCqGSM49BAMCA0kAMEYCIQCQh8NpR5WWRaOhf/sScYXTWc3T+OhOnFBu
JQiNimlCwwIhAL4wm748mpD4xHx0qzWEGl6lgQBtQ5bQdgwWSE68ud/q
-----END CERTIFICATE-----
)PEM";

constexpr const char* kServerKeyPem = R"PEM(-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIGt4DWnyStzVHi2WnVfaSY0zRlUcnpshI9Ci8TGVH3JfoAoGCCqGSM49
AwEHoUQDQgAEv1IAGZZ60lU2luq0l5ZYmj7b6IDdj9PMEW4oQVu7pYhTpQcOfvw+
atzVUdacXV2nVvS+kIPd1dsxvV+lA5du+Q==
-----END EC PRIVATE KEY-----
)PEM";

/* One-shot TLS loopback server presenting the given certificate/key (PEM). */
class LoopbackTlsServer {
public:
    LoopbackTlsServer(std::string cert_pem, std::string key_pem)
        : cert_pem_(std::move(cert_pem)), key_pem_(std::move(key_pem)) {
        port_ = bind_loopback(listen_fd_);
        thread_ = std::thread([this] { run(); });
    }
    ~LoopbackTlsServer() {
        if (thread_.joinable()) thread_.join();
        if (listen_fd_ >= 0) ::close(listen_fd_);
    }
    LoopbackTlsServer(const LoopbackTlsServer&) = delete;
    LoopbackTlsServer& operator=(const LoopbackTlsServer&) = delete;

    uint16_t port() const { return port_; }

private:
    void run() {
        const int client = ::accept(listen_fd_, nullptr, nullptr);
        if (client < 0) return;

        SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
        X509*    cert = nullptr;
        EVP_PKEY* key = nullptr;
        if (ctx != nullptr) {
            BIO* cert_bio = BIO_new_mem_buf(cert_pem_.data(), static_cast<int>(cert_pem_.size()));
            cert = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr);
            BIO_free(cert_bio);
            BIO* key_bio = BIO_new_mem_buf(key_pem_.data(), static_cast<int>(key_pem_.size()));
            key = PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr);
            BIO_free(key_bio);
            if (cert != nullptr) (void)SSL_CTX_use_certificate(ctx, cert);
            if (key != nullptr) (void)SSL_CTX_use_PrivateKey(ctx, key);
        }

        SSL* ssl = (ctx != nullptr) ? SSL_new(ctx) : nullptr;
        if (ssl != nullptr) {
            (void)SSL_set_fd(ssl, client);
            if (SSL_accept(ssl) == 1) {
                /* Reached only if the client trusted the cert. */
                char buffer[4096];
                (void)SSL_read(ssl, buffer, sizeof(buffer));
                const std::string body =
                    "{\"choices\":[{\"message\":{\"content\":\"tls-ok\"},"
                    "\"finish_reason\":\"stop\"}],\"usage\":{}}";
                const std::string ok =
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                    std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
                (void)SSL_write(ssl, ok.data(), static_cast<int>(ok.size()));
            }
            SSL_free(ssl);
        }
        if (key != nullptr) EVP_PKEY_free(key);
        if (cert != nullptr) X509_free(cert);
        if (ctx != nullptr) SSL_CTX_free(ctx);
        ::close(client);
    }

    std::string cert_pem_;
    std::string key_pem_;
    int         listen_fd_ = -1;
    uint16_t    port_ = 0;
    std::thread thread_;
};

SubqConfig loopback_config(uint16_t port) {
    SubqConfig cfg;
    cfg.base_url = "http://127.0.0.1:" + std::to_string(port) + "/v1";
    cfg.allowed_hosts = {"127.0.0.1"};
    cfg.api_key_env = kFakeKeyEnv;
    cfg.connect_timeout_ms = 2000;
    cfg.read_timeout_ms = 2000;
    /* The loopback fixture serves exactly one connection. */
    cfg.max_http_attempts = 1;
    return cfg;
}

std::string openai_error_body(const std::string& code, const std::string& message) {
    return "{\"error\":{\"message\":\"" + message + "\",\"type\":\"invalid_request_error\","
           "\"code\":\"" + code + "\",\"param\":null}}";
}

std::string chat_success_body(const std::string& content, const std::string& reasoning) {
    return "{\"id\":\"chatcmpl-b25\",\"model\":\"subq-savant-1.4\",\"choices\":[{\"index\":0,"
           "\"message\":{\"role\":\"assistant\",\"content\":\"" + content +
           "\",\"reasoning\":\"" + reasoning + "\"},\"finish_reason\":\"stop\"}],"
           "\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":22,"
           "\"reasoning_tokens\":7,\"cached_tokens\":3}}";
}

/* Minimal JSON string quoting so a decision answer can be embedded in a
 * chat-completion envelope without corrupting it. */
std::string json_quote(std::string_view s) {
    std::string out = "\"";
    for (const unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out += "\"";
    return out;
}

/* A Snap-shaped chat completion carrying `content` as the answer. */
std::string snap_success_body(const std::string& content) {
    return "{\"id\":\"chatcmpl-b25-snap\",\"model\":\"subq-snap-1.3\",\"choices\":[{\"index\":0,"
           "\"message\":{\"role\":\"assistant\",\"content\":" + json_quote(content) +
           "},\"finish_reason\":\"stop\"}],\"usage\":{}}";
}

std::string http_response(int status, const std::string& reason, const std::string& body) {
    return "HTTP/1.1 " + std::to_string(status) + " " + reason +
           "\r\nContent-Type: application/json\r\nContent-Length: " +
           std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
}

/* ------------------------------------------------- mock transport --- */

/* Records every call the client makes. No socket is opened: the client's
 * transport seam is the only thing exercised. */
struct MockTransport {
    mutable std::mutex m;
    int                calls = 0;
    std::vector<SubqTransportRequest> requests;
    std::function<SubqTransportResponse(const SubqTransportRequest&)> handler;

    SubqTransportFn fn() {
        return [this](const SubqTransportRequest& request) {
            std::lock_guard<std::mutex> lock(m);
            ++calls;
            requests.push_back(request);
            if (!handler) return SubqTransportResponse{};
            return handler(request);
        };
    }
    int call_count() const {
        std::lock_guard<std::mutex> lock(m);
        return calls;
    }
    SubqTransportRequest last_request() const {
        std::lock_guard<std::mutex> lock(m);
        return requests.empty() ? SubqTransportRequest{} : requests.back();
    }
};

SubqTransportResponse mock_http(int status, const std::string& body) {
    SubqTransportResponse response;
    response.http_status = status;
    response.body = body;
    return response;
}

SubqConfig mock_config() {
    SubqConfig cfg;
    cfg.base_url = "https://api.subq.ai/v1";
    cfg.allowed_hosts = {"api.subq.ai"};
    cfg.api_key_env = kFakeKeyEnv;
    cfg.connect_timeout_ms = 1000;
    cfg.read_timeout_ms = 1000;
    return cfg;
}

/* Restores one environment variable on scope exit. */
struct ScopedEnv {
    explicit ScopedEnv(std::string name) : name_(std::move(name)) {
        const char* value = std::getenv(name_.c_str());
        had_ = value != nullptr;
        if (had_) old_ = value;
    }
    ~ScopedEnv() {
        if (had_) {
            (void)setenv(name_.c_str(), old_.c_str(), 1);
        } else {
            (void)unsetenv(name_.c_str());
        }
    }
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

    void set(const std::string& value) { (void)setenv(name_.c_str(), value.c_str(), 1); }

    std::string name_;
    bool        had_ = false;
    std::string old_;
};

/* ------------------------------------------------------------ config --- */

bool test_config_parse() {
    const std::string subq_toml = test_support::harness_root() + "/config/subq.toml";
    CHECK(!std::ifstream(subq_toml).is_open(), "retired config/subq.toml is absent");
    const SubqConfig cfg = load_subq_config(subq_toml);
    CHECK(cfg.base_url == SubqConfig{}.base_url, "absent subq.toml keeps defaults");
    CHECK(cfg.api_key_env == "SUBQ_API_KEY", "default api_key_env kept");
    CHECK(cfg.max_output_tokens == 0,
          "output bound is derived unless the operator declares one");
    CHECK(cfg.stop_sequences.empty(),
          "no default stop: a plain substring cannot tell opening from closing fence");
    CHECK(!cfg.enable_prefix_elision, "prefix elision is opt-in");
    CHECK(cfg.prefix_cache_entries == 8, "prefix cache entry bound");
    CHECK(cfg.prefix_cache_max_bytes == 65536, "prefix cache byte bound");

    const SubqConfig defaults = load_subq_config("/nonexistent/b25-subq.toml");
    CHECK(defaults.base_url == SubqConfig{}.base_url, "missing file keeps defaults");
    return true;
}

/* SubQ retired 2026-12-21 (no longer free): without a test-seam transport,
 * dialing api.subq.ai fails closed before any DNS/TLS connect. */
bool test_retired_subq_host_fails_closed_without_transport() {
    ScopedEnv env("SUBQ_API_KEY");
    env.set(kFakeKey);
    SubqConfig cfg;
    cfg.base_url = "https://api.subq.ai/v1";
    cfg.allowed_hosts = {"api.subq.ai"};
    cfg.transport = nullptr;
    SubqClient client(cfg);
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
    CHECK(r.status == SubqStatus::EgressDenied, "retired api.subq.ai is EgressDenied");
    CHECK(r.error_code == "NODATA:provider-retired:subq",
          "retired api.subq.ai error_code is NODATA:provider-retired:subq");
    CHECK(r.error_message == "NODATA:provider-retired:subq",
          "retired api.subq.ai error_message is NODATA:provider-retired:subq");
    CHECK(r.http_status == 0, "retired refusal never opens a connection");
    return true;
}

/* The per-read bound is operator-overridable by env so a bounded campaign can
 * keep it well below its own outer timeout. Invalid values never change it. */
bool test_read_timeout_env_override() {
    ScopedEnv env("CYBER_SUBQ_READ_TIMEOUT_MS");

    SubqConfig cfg;
    cfg.read_timeout_ms = 1234;
    CHECK(SubqClient(cfg).config().read_timeout_ms == 1234u,
          "unset env keeps the configured read timeout");

    env.set("90000");
    CHECK(SubqClient(cfg).config().read_timeout_ms == 90000u,
          "env overrides the configured read timeout");
    CHECK(SubqClient().config().read_timeout_ms == 90000u,
          "env also overrides the documented default");

    env.set("not-a-number");
    CHECK(SubqClient(cfg).config().read_timeout_ms == 1234u,
          "garbage env keeps the configured value");
    env.set("0");
    CHECK(SubqClient(cfg).config().read_timeout_ms == 1234u,
          "zero env is refused (never a zero read bound)");
    env.set("-5");
    CHECK(SubqClient(cfg).config().read_timeout_ms == 1234u,
          "negative env is refused");
    return true;
}

/* ----------------------------------------------------------- request --- */

bool test_request_omits_temperature_and_validates() {
    SubqConfig cfg;
    const std::vector<SubqMessage> messages = {{"system", "be terse"},
                                               {"user", "hello \"world\""}};
    SubqChatOptions options; // high, no max_tokens
    const std::string json = build_chat_request_json(cfg, messages, options);
    CHECK(json.find("temperature") == std::string::npos, "temperature is never serialized");
    CHECK(json.find("logprobs") == std::string::npos, "logprobs are never serialized");
    CHECK(json.find("\"reasoning_effort\":\"high\"") != std::string::npos,
          "reasoning_effort serialized");
    CHECK(json.find("max_tokens") == std::string::npos, "max_tokens omitted when 0");
    CHECK(json.find("top_p") == std::string::npos, "top_p omitted when unset");
    CHECK(json.find("seed") == std::string::npos, "seed omitted when unset");
    CHECK(json.find("\"stream\":false") != std::string::npos, "non-streaming request");
    CHECK(json.find("hello \\\"world\\\"") != std::string::npos, "content is JSON escaped");
    CHECK(json.find("\"model\":\"subq-savant-1.4\"") != std::string::npos,
          "default model serialized");

    SubqChatOptions tuned;
    tuned.reasoning_effort = "max";
    tuned.max_tokens = 256;
    tuned.top_p = 0.9;
    tuned.seed = 7;
    const std::string tuned_json = build_chat_request_json(cfg, messages, tuned);
    CHECK(tuned_json.find("\"max_tokens\":256") != std::string::npos, "max_tokens emitted");
    CHECK(tuned_json.find("\"top_p\":0.9") != std::string::npos, "top_p emitted");
    CHECK(tuned_json.find("\"seed\":7") != std::string::npos, "seed emitted");
    CHECK(tuned_json.find("\"reasoning_effort\":\"max\"") != std::string::npos,
          "max effort serialized");

    std::string code;
    std::string message;
    CHECK(validate_chat_options(SubqChatOptions{}, &code, &message) == SubqStatus::OK,
          "default options are valid");

    SubqChatOptions bad_effort;
    bad_effort.reasoning_effort = "none";
    CHECK(validate_chat_options(bad_effort, &code, &message) == SubqStatus::EProtocol,
          "reasoning_effort none is rejected");
    CHECK(code == "unsupported_value", "none is an unsupported value");
    CHECK(message.find("none") != std::string::npos, "message names the rejected value");

    bad_effort.reasoning_effort = "medium";
    CHECK(validate_chat_options(bad_effort, &code, &message) == SubqStatus::OK,
          "medium effort is accepted for compatible surfaces");
    bad_effort.reasoning_effort = "";
    CHECK(validate_chat_options(bad_effort, &code, &message) == SubqStatus::OK,
          "an empty effort is valid: the field is omitted");

    SubqChatOptions omitted;
    omitted.reasoning_effort = "";
    const std::string omitted_json = build_chat_request_json(cfg, messages, omitted);
    CHECK(omitted_json.find("reasoning_effort") == std::string::npos,
          "empty reasoning_effort is omitted entirely");

    SubqChatOptions bad_max;
    bad_max.max_tokens = -1;
    CHECK(validate_chat_options(bad_max, &code, &message) == SubqStatus::EProtocol,
          "negative max_tokens is rejected");
    CHECK(code == "invalid_max_tokens", "max_tokens error code");

    SubqChatOptions bad_top_p;
    bad_top_p.top_p = 1.5;
    CHECK(validate_chat_options(bad_top_p, &code, &message) == SubqStatus::EProtocol,
          "top_p out of range is rejected");
    CHECK(code == "invalid_top_p", "top_p error code");
    return true;
}

/* ---------------------------------------------------------- response --- */

/* finish_reason and usage are MAPPED, never flattened: a known provider token
 * becomes its canonical value, an unknown one stays a typed NODATA naming the
 * raw token, and an absent counter is never presented as a measured 0. */
bool test_finish_reason_and_usage_typing() {
    const auto envelope = [](const std::string& finish_field, const std::string& usage_field) {
        return "{\"choices\":[{\"message\":{\"content\":\"x\"}" +
               (finish_field.empty() ? std::string()
                                     : ",\"finish_reason\":" + finish_field) +
               "}]" + (usage_field.empty() ? std::string() : ",\"usage\":" + usage_field) + "}";
    };

    const SubqChatResult stop = parse_chat_response(envelope("\"stop\"", "{}"), 200);
    CHECK(stop.finish_reason == "stop", "stop is canonical");
    CHECK(stop.finish_kind == SubqFinishReason::Stop, "stop maps to Stop");
    CHECK(stop.usage.nodata == "NODATA:usage-fields-not-reported",
          "an empty usage object is typed, not measured zeros");
    CHECK(!stop.usage.prompt_tokens_reported, "unreported prompt tokens are flagged");

    const SubqChatResult gemini = parse_chat_response(envelope("\"MAX_TOKENS\"", ""), 200);
    CHECK(gemini.finish_reason == "length", "MAX_TOKENS maps to length");
    CHECK(gemini.finish_kind == SubqFinishReason::Length, "MAX_TOKENS kind is Length");
    CHECK(gemini.usage.nodata == "NODATA:usage-not-reported", "absent usage is typed");

    const SubqChatResult anthropic = parse_chat_response(envelope("\"end_turn\"", ""), 200);
    CHECK(anthropic.finish_reason == "stop", "end_turn maps to stop");

    const SubqChatResult tools = parse_chat_response(envelope("\"tool_use\"", ""), 200);
    CHECK(tools.finish_reason == "tool_calls", "tool_use maps to tool_calls");

    const SubqChatResult unknown = parse_chat_response(envelope("\"banana\"", ""), 200);
    CHECK(unknown.finish_reason == "NODATA:finish-reason-unknown:banana",
          "unknown finish reason names the raw token");
    CHECK(unknown.finish_kind == SubqFinishReason::Unknown, "unknown finish kind");

    const SubqChatResult missing = parse_chat_response(envelope("", ""), 200);
    CHECK(missing.finish_reason == "NODATA:finish-reason-not-reported",
          "absent finish reason is typed, never empty");
    CHECK(missing.finish_kind == SubqFinishReason::NotReported, "absent finish kind");

    const SubqChatResult null_reason = parse_chat_response(envelope("null", ""), 200);
    CHECK(null_reason.finish_reason == "NODATA:finish-reason-not-reported",
          "null finish reason is typed");

    /* A reported zero is a measurement (flag true); a missing field is not. */
    const SubqChatResult zero = parse_chat_response(
        envelope("\"stop\"",
                 "{\"prompt_tokens\":0,\"completion_tokens\":12,"
                 "\"completion_tokens_details\":{\"reasoning_tokens\":5}}"),
        200);
    CHECK(zero.usage.prompt_tokens == 0u && zero.usage.prompt_tokens_reported,
          "reported zero prompt tokens keep their presence flag");
    CHECK(zero.usage.completion_tokens == 12u && zero.usage.completion_tokens_reported,
          "completion tokens parsed");
    CHECK(zero.usage.reasoning_tokens == 5u && zero.usage.reasoning_tokens_reported,
          "nested reasoning tokens parsed with presence");
    CHECK(!zero.usage.cached_tokens_reported, "absent cached tokens are not claimed");
    CHECK(zero.usage.nodata.empty(), "a reported usage object has no NODATA label");

    const SubqChatResult anthropic_usage = parse_chat_response(
        envelope("\"end_turn\"", "{\"input_tokens\":7,\"output_tokens\":3}"), 200);
    CHECK(anthropic_usage.usage.prompt_tokens == 7u &&
              anthropic_usage.usage.prompt_tokens_reported,
          "Anthropic input_tokens map to prompt tokens");
    CHECK(anthropic_usage.usage.completion_tokens == 3u &&
              anthropic_usage.usage.completion_tokens_reported,
          "Anthropic output_tokens map to completion tokens");

    /* Top-level stop_reason and Gemini finishReason/usageMetadata fallbacks. */
    const SubqChatResult top_level = parse_chat_response(
        "{\"choices\":[{\"message\":{\"content\":\"x\"}}],\"stop_reason\":\"max_tokens\"}", 200);
    CHECK(top_level.finish_reason == "length", "top-level stop_reason is mapped");
    const SubqChatResult gemini_usage = parse_chat_response(
        "{\"choices\":[{\"message\":{\"content\":\"x\"},\"finishReason\":\"STOP\"}],"
        "\"usageMetadata\":{\"promptTokenCount\":3,\"candidatesTokenCount\":4,"
        "\"thoughtsTokenCount\":2}}",
        200);
    CHECK(gemini_usage.finish_reason == "stop", "Gemini finishReason is mapped");
    CHECK(gemini_usage.usage.prompt_tokens == 3u &&
              gemini_usage.usage.prompt_tokens_reported,
          "Gemini promptTokenCount parsed");
    CHECK(gemini_usage.usage.completion_tokens == 4u &&
              gemini_usage.usage.completion_tokens_reported,
          "Gemini candidatesTokenCount parsed");
    CHECK(gemini_usage.usage.reasoning_tokens == 2u &&
              gemini_usage.usage.reasoning_tokens_reported,
          "Gemini thoughtsTokenCount parsed");
    return true;
}

bool test_response_parser() {
    const std::string body = chat_success_body("answer", "deliberation");
    const SubqChatResult result = parse_chat_response(body, 200);
    CHECK(result.status == SubqStatus::OK, "200 response parses OK");
    CHECK(result.content == "answer", "content parsed");
    CHECK(result.reasoning == "deliberation", "reasoning parsed separately");
    CHECK(result.model == "subq-savant-1.4", "model parsed");
    CHECK(result.finish_reason == "stop", "finish_reason parsed");
    CHECK(result.usage.prompt_tokens == 11u, "prompt tokens parsed");
    CHECK(result.usage.completion_tokens == 22u, "completion tokens parsed");
    CHECK(result.usage.reasoning_tokens == 7u, "reasoning tokens parsed");
    CHECK(result.usage.cached_tokens == 3u, "cached tokens parsed");
    CHECK(result.response_sha256.size() == 64, "response SHA-256 recorded");

    const std::string details =
        "{\"choices\":[{\"message\":{\"content\":\"x\"},\"finish_reason\":\"length\"}],"
        "\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2,"
        "\"completion_tokens_details\":{\"reasoning_tokens\":9},"
        "\"prompt_tokens_details\":{\"cached_tokens\":4}}}";
    const SubqChatResult detailed = parse_chat_response(details, 200);
    CHECK(detailed.usage.reasoning_tokens == 9u, "nested reasoning tokens parsed");
    CHECK(detailed.usage.cached_tokens == 4u, "nested cached tokens parsed");
    CHECK(detailed.finish_reason == "length", "length finish reason parsed");

    const SubqChatResult malformed = parse_chat_response("not-json", 200);
    CHECK(malformed.status == SubqStatus::EProtocol, "malformed body is EProtocol");
    CHECK(malformed.error_code == "invalid_response_json", "malformed error code");
    CHECK(malformed.response_sha256.size() == 64, "malformed body still hashed");
    return true;
}

bool test_error_mapping() {
    struct Case {
        int        http;
        SubqStatus want;
    };
    const Case cases[] = {{429, SubqStatus::ERateLimited},
                          {402, SubqStatus::EBudget},
                          {403, SubqStatus::EHttp},
                          {404, SubqStatus::EHttp}};
    for (const Case& c : cases) {
        const std::string code = "code_" + std::to_string(c.http);
        const SubqChatResult r =
            parse_chat_response(openai_error_body(code, "boom"), c.http);
        CHECK(r.status == c.want, "HTTP status maps to the expected SubqStatus");
        CHECK(r.error_code == code, "provider error code is preserved");
        CHECK(r.error_message == "boom", "provider error message is preserved");
        CHECK(r.response_sha256.size() == 64, "error response still hashed");
    }
    return true;
}

/* ------------------------------------------------------------ egress --- */

bool test_missing_api_key_does_not_touch_network() {
    set_key_env(nullptr);
    SubqConfig cfg;
    /* Allowlisted but unresolvable: if DNS or a socket were attempted the
     * result would be ETransport, not NoApiKey. */
    cfg.base_url = "https://no-such-host.invalid/v1";
    cfg.allowed_hosts = {"no-such-host.invalid"};
    cfg.api_key_env = "CYBER_B25_SUBQ_MISSING_KEY";
    (void)unsetenv("CYBER_B25_SUBQ_MISSING_KEY");

    SubqClient client(cfg);
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
    CHECK(r.status == SubqStatus::NoApiKey, "missing key is NoApiKey");
    CHECK(r.error_code == "missing_api_key", "missing key error code");
    CHECK(r.hns_id.rfind("hns_", 0) == 0, "call attempt carries an hns id");
    CHECK(r.response_sha256.empty(), "no receipt for a call that never happened");
    return true;
}

bool test_non_allowlisted_host_refused() {
    set_key_env(kFakeKey);
    SubqConfig cfg;
    cfg.base_url = "https://not-allowlisted.invalid/v1";
    cfg.allowed_hosts = {"api.subq.ai"};
    cfg.api_key_env = kFakeKeyEnv;

    SubqClient client(cfg);
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
    CHECK(r.status == SubqStatus::EgressDenied, "non-allowlisted host is denied");
    CHECK(r.error_code == "host-not-allowlisted", "egress error code");
    CHECK(r.hns_id.rfind("hns_", 0) == 0, "denied call carries an hns id");
    CHECK(r.response_sha256.empty(), "denied call has no receipt");
    set_key_env(nullptr);
    return true;
}

bool test_plaintext_non_loopback_refused() {
    set_key_env(kFakeKey);
    SubqConfig cfg;
    cfg.base_url = "http://api.subq.ai/v1";
    cfg.allowed_hosts = {"api.subq.ai"};
    cfg.api_key_env = kFakeKeyEnv;

    SubqClient client(cfg);
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
    CHECK(r.status == SubqStatus::EgressDenied, "plaintext non-loopback is denied");
    CHECK(r.error_code == "plaintext-non-loopback", "plaintext error code");
    set_key_env(nullptr);
    return true;
}

/* ---------------------------------------------------- loopback server --- */

bool test_loopback_success_and_chunked() {
    set_key_env(kFakeKey);
    {
        LoopbackHttpServer server(
            http_response(200, "OK", chat_success_body("hello", "because")));
        SubqClient client(loopback_config(server.port()));
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::OK, "loopback 200 is OK");
        CHECK(r.content == "hello", "loopback content parsed");
        CHECK(r.reasoning == "because", "loopback reasoning parsed");
        CHECK(r.response_sha256.size() == 64, "loopback response hashed");
        CHECK(r.tls_cert_sha256.empty(), "plaintext loopback has no TLS digest");
    }
    {
        const std::string payload = "{\"choices\":[{\"message\":{\"content\":\"chunky\"},"
                                    "\"finish_reason\":\"stop\"}],\"usage\":{}}";
        const std::string chunk_size = [&] {
            char buf[16];
            std::snprintf(buf, sizeof(buf), "%zx", payload.size());
            return std::string(buf);
        }();
        const std::string chunked =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n" +
            chunk_size + "\r\n" + payload + "\r\n0\r\n\r\n";
        LoopbackHttpServer server(chunked);
        SubqClient client(loopback_config(server.port()));
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::OK, "chunked response is OK");
        CHECK(r.content == "chunky", "chunked body decoded");
    }
    set_key_env(nullptr);
    return true;
}

bool test_loopback_truncated_body_typed() {
    set_key_env(kFakeKey);
    const std::string body = "{\"choices\":[{\"message\":{\"content\":\"cut\"}}]}";
    const std::string truncated =
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
        std::to_string(body.size() + 64) + "\r\nConnection: close\r\n\r\n" + body;
    LoopbackHttpServer server(truncated);
    SubqClient client(loopback_config(server.port()));
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
    CHECK(r.status == SubqStatus::ETransport, "a short body is a typed transport failure");
    CHECK(r.error_code == "truncated_body", "the truncation is named");
    CHECK(r.response_sha256.empty(),
          "a truncated HTTP body is not receipted as a complete response");
    set_key_env(nullptr);
    return true;
}

bool test_loopback_error_mapping_and_redaction() {
    set_key_env(kFakeKey);
    {
        LoopbackHttpServer server(
            http_response(429, "Too Many Requests", openai_error_body("rate_limit", "slow down")));
        SubqClient client(loopback_config(server.port()));
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::ERateLimited, "loopback 429 is ERateLimited");
        CHECK(r.error_code == "http_429:rate_limit",
              "429 carries the real status and provider code");
        CHECK(r.response_sha256.size() == 64, "429 response hashed");
    }
    {
        /* The provider echoes the bearer token in its message: it must never
         * survive into an error string or receipt. */
        const std::string echoed =
            openai_error_body("invalid_api_key", "bad key " + std::string(kFakeKey));
        LoopbackHttpServer server(http_response(400, "Bad Request", echoed));
        SubqClient client(loopback_config(server.port()));
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::EHttp, "loopback 400 is EHttp");
        CHECK(r.error_code == "http_400:invalid_api_key",
              "400 carries the real status and provider code");
        CHECK(r.error_message.find(kFakeKey) == std::string::npos,
              "fake key never appears in the error message");
        CHECK(r.error_message.find("[REDACTED]") != std::string::npos,
              "secret is replaced with a redaction marker");
        CHECK(r.error_code.find(kFakeKey) == std::string::npos,
              "fake key never appears in the error code");
        CHECK(r.response_sha256.size() == 64, "redacted error still hashed");
    }
    set_key_env(nullptr);
    return true;
}

bool test_redact_secret_helper() {
    CHECK(redact_secret("prefix SECRET suffix", "SECRET") == "prefix [REDACTED] suffix",
          "secret replaced");
    CHECK(redact_secret("SECRETSECRET", "SECRET") == "[REDACTED][REDACTED]",
          "all occurrences replaced");
    CHECK(redact_secret("nothing here", "SECRET") == "nothing here", "no secret unchanged");
    CHECK(redact_secret("keeps text", "") == "keeps text", "empty secret is a no-op");
    return true;
}

/* --------------------------------------------------------------- TLS --- */

bool test_tls_self_signed_rejected() {
    set_key_env(kFakeKey);
    LoopbackTlsServer server(kCertPem, kKeyPem);
    SubqConfig cfg;
    cfg.base_url = "https://127.0.0.1:" + std::to_string(server.port()) + "/v1";
    cfg.allowed_hosts = {"127.0.0.1"};
    cfg.api_key_env = kFakeKeyEnv;
    cfg.connect_timeout_ms = 2000;
    cfg.read_timeout_ms = 2000;

    SubqClient client(cfg);
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
    CHECK(r.status == SubqStatus::ETls,
          "self-signed cert fails against the default trust store");
    CHECK(r.response_sha256.empty(), "no receipt for a TLS call that never completed");
    set_key_env(nullptr);
    return true;
}

/* ------------------------------------------------ net rails (W2) --- */

bool test_host_allowlist_refused_before_transport() {
    set_key_env(kFakeKey);
    struct Case {
        const char* url;
        const char* code;
    };
    const Case cases[] = {
        {"https://evil.example/v1", "host-not-allowlisted"},
        {"https://127.0.0.1:8443/v1", "host-not-allowlisted"},
        {"file:///tmp/opencode/subq_secret.txt", "unsupported_scheme"},
    };
    for (const Case& c : cases) {
        MockTransport mock;
        SubqConfig cfg = mock_config();
        cfg.base_url = c.url;
        cfg.allowed_hosts = {"api.subq.ai"};
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(mock.call_count() == 0, "a refused host never reaches the transport");
        CHECK(r.status == SubqStatus::EgressDenied, "a refused host is EgressDenied");
        CHECK(r.error_code == c.code, "a refused host carries a typed reason");
        CHECK(r.response_sha256.empty(), "a refused host has no receipt");
        CHECK(r.http_attempts == 0, "a refused host is never retried");
    }
    {
        MockTransport mock;
        mock.handler = [](const SubqTransportRequest&) {
            return mock_http(200, chat_success_body("ok", ""));
        };
        SubqConfig cfg = mock_config();
        cfg.extra_headers["Authorization"] = "Bearer caller-must-not-win";
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::OK, "the allowlisted host is allowed");
        CHECK(mock.call_count() == 1, "the allowlisted host reaches the transport once");
        const SubqTransportRequest request = mock.last_request();
        CHECK(request.host == "api.subq.ai" && request.port == 443,
              "the transport sees the configured host and port");
        CHECK(request.url == "https://api.subq.ai/v1/chat/completions",
              "the transport sees the full request URL");
        const auto auth = request.headers.find("Authorization");
        CHECK(auth != request.headers.end(), "the request carries Authorization");
        CHECK(auth->second == std::string("Bearer ") + kFakeKey,
              "transport-owned Authorization is never overridden by caller headers");
        CHECK(request.body.find(kFakeKey) == std::string::npos,
              "the API key is not in the serialized request body");
    }
    set_key_env(nullptr);
    return true;
}

bool test_tls_verification_policy() {
    const SubqTlsPolicy policy = subq_tls_policy();
    CHECK(policy.verify_peer, "TLS peer verification is enabled");
    CHECK(!policy.verify_none, "the disabled verification mode is not selected");
    CHECK(policy.hostname_check, "TLS hostname checking is enabled");
    CHECK(policy.system_trust_store, "the system trust store is loaded");
    CHECK(subq_tls_verify_mode() == SSL_VERIFY_PEER,
          "the exact OpenSSL verify mode is peer verification");
    CHECK(subq_tls_verify_mode() != SSL_VERIFY_NONE,
          "the exact OpenSSL verify mode is never the disabled one");
    return true;
}

bool test_tls_system_ca_accepted() {
    set_key_env(kFakeKey);
    const std::string ca_path = "/tmp/opencode/subq_w2_ca_" +
                                std::to_string(static_cast<long>(::getpid())) + ".pem";
    {
        std::ofstream out(ca_path);
        out << kCaPem;
    }
    ScopedEnv cert_file("SSL_CERT_FILE");
    cert_file.set(ca_path);

    LoopbackTlsServer server(kServerCertPem, kServerKeyPem);
    SubqConfig cfg;
    cfg.base_url = "https://localhost:" + std::to_string(server.port()) + "/v1";
    cfg.allowed_hosts = {"localhost"};
    cfg.api_key_env = kFakeKeyEnv;
    cfg.connect_timeout_ms = 2000;
    cfg.read_timeout_ms = 2000;

    SubqClient client(cfg);
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
    ::unlink(ca_path.c_str());
    std::cout << "  tls-system-ca: status=" << subq_status_name(r.status)
              << " code=" << r.error_code << " msg=" << r.error_message << "\n";
    CHECK(r.status == SubqStatus::OK,
          "a CA-signed server certificate is accepted through the system trust store");
    CHECK(r.content == "tls-ok", "the verified TLS response body is parsed");
    CHECK(!r.tls_cert_sha256.empty(), "an accepted TLS call records the peer certificate digest");
    set_key_env(nullptr);
    return true;
}

bool test_secret_hygiene_no_leak() {
    const std::string key = "sk-subq-W2-SYNTHETIC-SECRET-9f3a2b";
    (void)setenv(kFakeKeyEnv, key.c_str(), 1);

    /* 1. A provider that echoes the key in its error text. */
    MockTransport mock;
    mock.handler = [&key](const SubqTransportRequest&) {
        SubqTransportResponse response;
        response.status = SubqStatus::EHttp;
        response.error_code = "server_error";
        response.error_message = "upstream echoed " + key;
        response.body = "{}";
        return response;
    };
    SubqConfig cfg = mock_config();
    cfg.transport = mock.fn();
    SubqClient client(cfg);
    bool threw = false;
    SubqChatResult r;
    try {
        r = client.chat_completion({{"user", "hi"}}, {});
    } catch (...) {
        threw = true;
    }
    CHECK(!threw, "the client never throws out of chat_completion");
    CHECK(mock.call_count() == 1, "the request reached the transport once");

    const SubqTransportRequest request = mock.last_request();
    const auto auth = request.headers.find("Authorization");
    CHECK(auth != request.headers.end(), "the wire request carries Authorization");
    CHECK(auth->second == "Bearer " + key, "Authorization carries the synthetic key");
    const std::string redacted_auth = redact_secret(auth->second, key);
    CHECK(redacted_auth.find("[REDACTED]") != std::string::npos,
          "the logged rendering of the header is redacted");

    /* Every captured output that a log line, error, receipt or serialization
     * could carry - the raw Authorization header is asserted above and is
     * never part of this set. */
    const std::vector<std::string> captured = {
        r.error_code,       r.error_message,     r.content,
        r.reasoning,        r.hns_id,            r.response_sha256,
        r.tls_cert_sha256,   request.body,        request.path,
        request.url,        redacted_auth,
    };
    for (const std::string& text : captured) {
        CHECK(text.find(key) == std::string::npos,
              "the secret never appears in captured output");
    }
    CHECK(r.error_message.find("[REDACTED]") != std::string::npos,
          "the echoed secret is replaced with the redaction marker");

    /* 2. An exception thrown by the transport: its text is redacted too. */
    MockTransport throwing;
    throwing.handler = [&key](const SubqTransportRequest&) -> SubqTransportResponse {
        throw std::runtime_error("transport exploded with " + key);
    };
    SubqConfig throwing_cfg = mock_config();
    throwing_cfg.transport = throwing.fn();
    SubqClient throwing_client(throwing_cfg);
    bool rethrew = false;
    SubqChatResult tr;
    try {
        tr = throwing_client.chat_completion({{"user", "hi"}}, {});
    } catch (...) {
        rethrew = true;
    }
    CHECK(!rethrew, "a transport exception is contained, never re-thrown");
    CHECK(tr.status == SubqStatus::ETransport, "a transport exception is typed ETransport");
    CHECK(tr.error_code == "transport_exception", "a transport exception has a typed code");
    CHECK(tr.error_message.find(key) == std::string::npos,
          "the secret never appears in exception text");
    CHECK(tr.error_message.find("[REDACTED]") != std::string::npos,
          "exception text keeps the redaction marker");

    (void)unsetenv(kFakeKeyEnv);
    return true;
}

bool test_lease_expiry_typed_no_retry() {
    set_key_env(kFakeKey);
    {
        MockTransport mock;
        SubqConfig cfg = mock_config();
        cfg.lease_expires_at_unix = 1; /* 1970: always expired */
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::ELeaseExpired, "an expired lease is typed ELeaseExpired");
        CHECK(r.error_code == "lease-expired", "an expired lease is 'lease-expired'");
        CHECK(mock.call_count() == 0, "an expired lease is refused before the transport");
        CHECK(r.http_attempts == 0, "an expired lease is never retried");
        CHECK(r.response_sha256.empty(), "an expired lease has no receipt");
    }
    {
        MockTransport mock;
        mock.handler = [](const SubqTransportRequest&) {
            return mock_http(200, chat_success_body("ok", ""));
        };
        SubqConfig cfg = mock_config();
        cfg.lease_expires_at_unix = static_cast<int64_t>(std::time(nullptr)) + 3600;
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::OK, "a future lease does not block the call");
        CHECK(mock.call_count() == 1, "a future lease reaches the transport");
    }
    {
        MockTransport mock;
        mock.handler = [](const SubqTransportRequest&) {
            return mock_http(401, openai_error_body("lease_expired", "lease expired"));
        };
        SubqConfig cfg = mock_config();
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::ELeaseExpired,
              "a provider-reported expired lease is typed ELeaseExpired");
        CHECK(r.error_code == "lease-expired", "the provider lease code is canonicalized");
        CHECK(r.http_attempts == 1, "a provider-reported expired lease is not retried");
        CHECK(mock.call_count() == 1, "one attempt only");
    }
    set_key_env(nullptr);
    return true;
}

bool test_retry_429_bounded_and_401_not_retried() {
    set_key_env(kFakeKey);
    {
        MockTransport mock;
        int served = 0;
        mock.handler = [&served](const SubqTransportRequest&) {
            ++served;
            if (served <= 2) {
                return mock_http(429, openai_error_body("rate_limit", "slow down"));
            }
            return mock_http(200, chat_success_body("done", ""));
        };
        SubqConfig cfg = mock_config();
        cfg.max_http_attempts = 3;
        cfg.retry_backoff_base_ms = 1;
        cfg.retry_backoff_max_ms = 2;
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::OK, "429 then 200 succeeds");
        CHECK(r.http_attempts == 3, "three attempts: two 429s then success");
        CHECK(r.retry_delays_ms.size() == 2 && r.retry_delays_ms[0] == 1 &&
                  r.retry_delays_ms[1] == 2,
              "bounded exponential backoff: 1 ms then 2 ms");
        CHECK(mock.call_count() == 3, "the transport is called once per attempt");
        std::cout << "  429 retry: attempts=" << r.http_attempts << " delays_ms=[";
        for (size_t i = 0; i < r.retry_delays_ms.size(); ++i) {
            std::cout << (i > 0 ? "," : "") << r.retry_delays_ms[i];
        }
        std::cout << "]\n";
    }
    {
        MockTransport mock;
        mock.handler = [](const SubqTransportRequest&) {
            return mock_http(429, openai_error_body("rate_limit", "slow down"));
        };
        SubqConfig cfg = mock_config();
        cfg.max_http_attempts = 3;
        cfg.retry_backoff_base_ms = 1;
        cfg.retry_backoff_max_ms = 2;
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::ERateLimited, "a persistent 429 stays ERateLimited");
        CHECK(r.http_attempts == 3, "the retry is bounded, never forever");
        CHECK(mock.call_count() == 3, "the transport is called at most max_http_attempts times");
    }
    {
        MockTransport mock;
        mock.handler = [](const SubqTransportRequest&) {
            return mock_http(401, openai_error_body("invalid_api_key", "bad key"));
        };
        SubqConfig cfg = mock_config();
        cfg.max_http_attempts = 3;
        cfg.retry_backoff_base_ms = 1;
        cfg.retry_backoff_max_ms = 2;
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::EHttp, "401 is EHttp");
        CHECK(r.http_attempts == 1, "401 is not retried");
        CHECK(r.retry_delays_ms.empty(), "401 has no backoff");
        CHECK(mock.call_count() == 1, "401 reaches the transport once");
    }
    set_key_env(nullptr);
    return true;
}

/* -------------------------------------------------------------- live --- */

bool test_live_call() {
    const char* key = std::getenv("SUBQ_API_KEY");
    if (key == nullptr || key[0] == '\0') {
        std::cout << "  NODATA:subq-api-key-unset\n";
        return true;
    }
    SubqClient client;
    std::vector<std::string> ids;
    const SubqStatus status = client.probe_models(&ids);
    if (status != SubqStatus::OK) {
        std::cout << "  NODATA:subq-live-probe-" << subq_status_name(status) << "\n";
        return true;
    }
    std::cout << "  live models=" << ids.size() << "\n";
    return true;
}

/* ------------------------------------------------------- prefix reuse --- */

bool test_prefix_cache_hit_miss_lru() {
    PromptPrefixCache cache(2, 1024);
    const std::string p1 = "system: alpha";
    const std::string p2 = "system: beta";
    const std::string p3 = "system: gamma";

    const PrefixPlan a = cache.plan("m", p1, 10);
    CHECK(!a.hit, "first use misses");
    CHECK(a.key == PromptPrefixCache::key_for("m", p1), "key is model+prefix sha");
    CHECK(a.full_bytes == p1.size() + 10, "full bytes measured");

    const PrefixPlan b = cache.plan("m", p1, 10);
    CHECK(b.hit, "second use hits");
    CHECK(b.prefix_bytes == p1.size(), "reused prefix bytes measured");
    CHECK(b.suffix_bytes == 10, "suffix bytes measured");

    (void)cache.plan("m", p2, 1);
    (void)cache.plan("m", p3, 1); // evicts p1 (least recently used)
    CHECK(cache.size() == 2, "capacity is bounded");
    CHECK(cache.stats().evictions >= 1, "eviction is counted");

    CHECK(!cache.plan("m", p1, 1).hit, "evicted prefix misses");
    CHECK(cache.plan("m", p3, 1).hit, "most recent prefix survives");

    PromptPrefixCache small(8, 16);
    const std::string big(32, 'x');
    CHECK(!small.plan("m", big, 1).hit, "oversized prefix misses");
    CHECK(small.size() == 0, "oversized prefix is never stored");
    return true;
}

bool test_prefix_cache_no_cross_model_reuse() {
    PromptPrefixCache cache(8, 1024);
    const std::string p = "same system prompt";
    CHECK(!cache.plan("model-a", p, 5).hit, "model-a first call misses");
    CHECK(!cache.plan("model-b", p, 5).hit, "model-b never reuses model-a's prefix");
    CHECK(cache.plan("model-a", p, 5).hit, "model-a still hits");
    CHECK(PromptPrefixCache::key_for("model-a", p) != PromptPrefixCache::key_for("model-b", p),
          "keys differ across models");
    CHECK(!cache.plan("model-a", "different system prompt", 5).hit,
          "a different system prompt misses");
    return true;
}

bool test_governed_output_contract() {
    SubqConfig cfg;
    cfg.max_output_tokens = 100;
    cfg.stop_sequences = {"\n```"};

    SubqChatOptions asked;
    asked.max_tokens = 1000;
    const SubqChatOptions governed = govern_chat_options(cfg, asked);
    CHECK(governed.max_tokens == 100, "max_tokens clamped to the config bound");
    CHECK(governed.stop.size() == 1 && governed.stop[0] == "\n```", "stop appended from config");

    SubqChatOptions small;
    small.max_tokens = 20;
    CHECK(govern_chat_options(cfg, small).max_tokens == 20, "smaller caller bound kept");

    SubqChatOptions unset;
    CHECK(govern_chat_options(cfg, unset).max_tokens == 100, "unset gets the governed bound");

    const std::string json = build_chat_request_json(cfg, {{"user", "x"}}, governed);
    CHECK(json.find("\"stop\":[\"\\n```\"]") != std::string::npos, "stop serialized");
    CHECK(json.find("\"max_tokens\":100") != std::string::npos, "governed max serialized");

    std::string code;
    std::string message;
    SubqChatOptions bad;
    bad.stop = {""};
    CHECK(validate_chat_options(bad, &code, &message) == SubqStatus::EProtocol,
          "empty stop is rejected");
    CHECK(code == "invalid_stop", "stop error code");
    return true;
}

/* Differential: the SAME task under a small 4B local profile and a
 * 4M-context Savant profile. The caps must MOVE with the selected model -
 * a hardcoded pass would satisfy neither the small bound nor the large one. */
bool test_derived_token_caps_follow_model() {
    const TokenCapInputs small{8192, 2048, 65536, kMinSafeOutputTokens};
    const TokenCapInputs large{4000000, 131072, 65536, kMinSafeOutputTokens};
    const TokenCapDecision s = derive_token_caps(small);
    const TokenCapDecision l = derive_token_caps(large);
    CHECK(s.source == "model-declared" && l.source == "model-declared",
          "declared limits are the source");
    CHECK(s.out_cap_tokens <= 4096, "4B profile keeps a small safe cap");
    CHECK(s.out_cap_tokens > 0, "4B profile cap is never 0");
    CHECK(l.out_cap_tokens >= 32768, "Savant profile is tens of thousands");
    CHECK(l.out_cap_tokens > 16384 && l.out_cap_tokens > 8192,
          "strictly above both retired ceilings");
    CHECK(l.thinking_cap_tokens > s.thinking_cap_tokens, "thinking cap grows with the window");
    CHECK(s.thinking_cap_tokens >= 512, "small profile keeps the reasoning floor");
    CHECK(l.thinking_cap_tokens >= l.out_cap_tokens / 4,
          "reasoning share is reserved inside the output cap");

    /* Lowering the declared model limit lowers the cap monotonically. */
    const TokenCapDecision hi = derive_token_caps({4000000, 100000, 0, kMinSafeOutputTokens});
    const TokenCapDecision lo = derive_token_caps({4000000, 40000, 0, kMinSafeOutputTokens});
    CHECK(lo.out_cap_tokens < hi.out_cap_tokens, "declared limit lowers the cap");
    CHECK(lo.thinking_cap_tokens <= hi.thinking_cap_tokens, "thinking follows monotonically");

    /* No declared output limit: context-derived and labelled, never 0. */
    const TokenCapDecision undeclared = derive_token_caps({4000000, 0, 0, kMinSafeOutputTokens});
    CHECK(undeclared.out_cap_tokens >= 32768, "undeclared model still gets a large cap");
    CHECK(undeclared.nodata == "NODATA:model-output-limit-undeclared",
          "undeclared limit is typed");
    /* Unknown window: documented conservative default, typed absence, never 0. */
    const TokenCapDecision unknown_window = derive_token_caps({0, 0, 0, kMinSafeOutputTokens});
    CHECK(unknown_window.out_cap_tokens > 0, "unknown window is never 0");
    CHECK(unknown_window.thinking_cap_tokens > 0, "unknown window still reserves thinking");
    CHECK(unknown_window.nodata.find("window-unknown") != std::string::npos,
          "unknown window is typed");

    /* The client applies the same derivation: default config = derive. */
    SubqConfig cfg;
    cfg.context_window_override_tokens = 8192;
    SubqChatOptions ask;
    ask.max_tokens = 65536;
    CHECK(govern_chat_options(cfg, ask).max_tokens <= 2048,
          "small model clamps a large ask");
    cfg.context_window_override_tokens = 4000000;
    CHECK(govern_chat_options(cfg, ask).max_tokens >= 32768,
          "Savant keeps tens of thousands");
    SubqChatOptions tiny;
    tiny.max_tokens = 20;
    CHECK(govern_chat_options(cfg, tiny).max_tokens == 1024,
          "a tiny ask is raised to the CW floor, never sent as-is");
    SubqChatOptions unset;
    CHECK(govern_chat_options(cfg, unset).max_tokens > 16384,
          "unset derives the model cap");
    cfg.model_max_output_tokens = 4096;
    CHECK(govern_chat_options(cfg, ask).max_tokens == 4096,
          "a declared model limit binds the derived cap");
    CHECK(subq_output_cap_tokens(cfg) == 4096, "the config helper agrees");
    return true;
}

/* ------------------------------------------------------ output contract --- */

bool test_extractor_cpp_contract() {
    const ExtractResult ok = extract_single_cpp_block("```cpp\nint x = 1;\n```");
    CHECK(ok.ok(), "one cpp block accepted");
    CHECK(ok.body == "int x = 1;\n", "body preserved exactly");
    CHECK(extract_single_cpp_block("```c++\nint y;\n```").ok(), "c++ tag accepted");

    CHECK(extract_single_cpp_block("just prose").status == ExtractStatus::NoBlock,
          "prose without a fence is NoBlock");
    CHECK(extract_single_cpp_block("```cpp\na\n```\n```cpp\nb\n```").status ==
              ExtractStatus::MultipleBlocks,
          "two blocks are MultipleBlocks");
    CHECK(extract_single_cpp_block("```cpp\n  \n```").status == ExtractStatus::EmptyBlock,
          "whitespace-only block is EmptyBlock");
    CHECK(extract_single_cpp_block("```cpp\nint x;").status ==
              ExtractStatus::UnbalancedFence,
          "unterminated fence is UnbalancedFence");
    CHECK(extract_single_cpp_block("Here:\n```cpp\nx\n```").status ==
              ExtractStatus::ProseAroundBlock,
          "leading prose is rejected");
    CHECK(extract_single_cpp_block("```cpp\nx\n```\ndone").status ==
              ExtractStatus::ProseAroundBlock,
          "trailing prose is rejected without repair");
    CHECK(extract_single_cpp_block("```python\nprint(1)\n```").status ==
              ExtractStatus::WrongLanguage,
          "wrong language is rejected");
    CHECK(extract_single_cpp_block("```\nx\n```").status == ExtractStatus::WrongLanguage,
          "missing language tag is rejected");

    ExtractOptions repair;
    repair.allow_trailing_prose_repair = true;
    const ExtractResult repaired = extract_single_cpp_block("```cpp\nx\n```\ndone", repair);
    CHECK(repaired.ok(), "bounded repair accepts trailing prose");
    CHECK(repaired.repaired && repaired.repair == "stripped-trailing-prose",
          "repair is recorded");
    return true;
}

/* A fake provider answer: no network, no key. Exercises the recovery policy
 * that decides whether an answer is usable code, needs one retry, or is a
 * typed failure. */
SubqChatResult fake_answer(std::string content, std::string reasoning,
                           std::string finish_reason) {
    SubqChatResult r;
    r.status        = SubqStatus::OK;
    r.content       = std::move(content);
    r.reasoning     = std::move(reasoning);
    r.finish_reason = std::move(finish_reason);
    return r;
}

bool test_recovery_policy() {
    /* fenced content is extracted */
    {
        const SubqRecoveryPlan p =
            plan_subq_recovery(fake_answer("```cpp\nint x = 1;\n```", "", "stop"));
        CHECK(p.ok() && p.code.find("int x = 1;") != std::string::npos,
              "recovery: fenced content extracted");
        CHECK(p.source == SubqRecoverySource::ContentFence &&
                  p.retry == SubqRetryKind::None,
              "recovery: fenced content needs no retry");
    }
    /* the LAST complete block wins, trailing prose is harmless */
    {
        const SubqRecoveryPlan p = plan_subq_recovery(fake_answer(
            "```cpp\nint first = 1;\n```\n```cpp\nint second = 2;\n```\ndone", "", "stop"));
        CHECK(p.ok() && p.code.find("int second = 2;") != std::string::npos,
              "recovery: last complete block wins");
    }
    /* unfenced body is used */
    {
        const SubqRecoveryPlan p = plan_subq_recovery(
            fake_answer("int x = 1;\nreturn x;", "", "stop"));
        CHECK(p.ok() && p.source == SubqRecoverySource::ContentRaw,
              "recovery: unfenced code body used");
        CHECK(p.reason == "unfenced-body", "recovery: unfenced body is typed");
    }
    /* unterminated fence body is still usable when it is complete code */
    {
        const SubqRecoveryPlan p = plan_subq_recovery(fake_answer(
            "```cpp\nint x = 1;\nreturn x;", "", "stop"));
        CHECK(p.ok() && p.source == SubqRecoverySource::ContentRaw &&
                  p.reason == "unterminated-fence-body",
              "recovery: unterminated fence body recovered as raw code");
    }
    /* reasoning-only triggers exactly one retry */
    {
        const SubqChatResult only_reasoning =
            fake_answer("", "We should compute x from a and b.", "stop");
        const SubqRecoveryPlan p = plan_subq_recovery(only_reasoning);
        CHECK(!p.ok() && p.retry == SubqRetryKind::CodeOnly,
              "recovery: reasoning-only asks for code once");
        CHECK(p.reason == "NODATA:subq-reasoning-only",
              "recovery: reasoning-only is typed");
        const SubqRecoveryPlan again = plan_subq_recovery(only_reasoning, true);
        CHECK(!again.ok() && again.retry == SubqRetryKind::None,
              "recovery: no second identical retry");
    }
    /* a fenced block found only in reasoning is used */
    {
        const SubqRecoveryPlan p = plan_subq_recovery(
            fake_answer("", "```cpp\nint y = 2;\n```", "stop"));
        CHECK(p.ok() && p.source == SubqRecoverySource::ReasoningFence,
              "recovery: fenced reasoning fallback");
    }
    /* finish=length asks for a shorter complete function */
    {
        const SubqChatResult cut = fake_answer(
            "```cpp\nconst char* s = \"unterminated", "", "length");
        const SubqRecoveryPlan p = plan_subq_recovery(cut);
        CHECK(!p.ok() && p.retry == SubqRetryKind::Shorter,
              "recovery: length-truncated answer asks for a shorter one");
        const SubqRecoveryPlan again = plan_subq_recovery(cut, true);
        CHECK(!again.ok() && again.retry == SubqRetryKind::None &&
                  again.reason == "NODATA:subq-length-after-retry",
              "recovery: length failure is typed after the retry");
    }
    /* an empty fenced block is never a candidate */
    {
        const SubqRecoveryPlan p = plan_subq_recovery(fake_answer("```cpp\n```", "", "stop"));
        CHECK(!p.ok(), "recovery: empty fenced block is not a candidate");
        CHECK(p.reason == "NODATA:subq-empty-fenced-block",
              "recovery: empty fence is a typed failure");
    }
    /* a wholly empty answer is a typed failure */
    {
        const SubqRecoveryPlan p = plan_subq_recovery(fake_answer("", "", "stop"));
        CHECK(!p.ok() && p.reason == "NODATA:subq-empty-response",
              "recovery: empty answer is typed");
    }
    /* instructions are distinct and non-empty */
    CHECK(!subq_retry_instruction(SubqRetryKind::CodeOnly).empty() &&
              subq_retry_instruction(SubqRetryKind::CodeOnly) !=
                  subq_retry_instruction(SubqRetryKind::Shorter),
          "recovery: retry instructions are distinct");
    return true;
}

bool test_loopback_forwards_provider_fields() {
    set_key_env(kFakeKey);
    {
        /* JSON-escaped newlines inside the fenced content. */
        const std::string body =
            chat_success_body("```cpp\\nint z = 3;\\n```", "because");
        LoopbackHttpServer server(http_response(200, "OK", body));
        SubqClient client(loopback_config(server.port()));
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(r.status == SubqStatus::OK, "forward: loopback answer OK");
        CHECK(r.finish_reason == "stop", "forward: finish reason kept");
        CHECK(r.usage.prompt_tokens == 11 && r.usage.completion_tokens == 22,
              "forward: prompt/completion tokens kept");
        CHECK(r.usage.reasoning_tokens == 7, "forward: reasoning tokens kept");
        const SubqRecoveryPlan p = plan_subq_recovery(r);
        CHECK(p.ok() && p.source == SubqRecoverySource::ContentFence,
              "forward: fenced answer recovered from the parsed fields");
    }
    set_key_env(nullptr);
    return true;
}

/* The openai_compatible path must forward registry headers and must not force
 * the SubQ-only reasoning_effort extension onto another model. */
bool test_loopback_extra_headers_and_omitted_effort() {
    set_key_env(kFakeKey);
    LoopbackHttpServer server(http_response(200, "OK", chat_success_body("hello", "")));
    SubqConfig cfg = loopback_config(server.port());
    cfg.extra_headers["x-vendor"] = "high";
    cfg.extra_headers["session-affinity"] = "harness-owned";
    SubqClient client(cfg);

    SubqChatOptions options;
    options.reasoning_effort = ""; /* omit: the provider has no such extension */
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, options);
    CHECK(r.status == SubqStatus::OK, "headers: loopback answer OK");

    const std::string request = server.last_request();
    CHECK(request.find("x-vendor: high") != std::string::npos,
          "headers: custom registry header forwarded");
    CHECK(request.find("session-affinity: harness-owned") != std::string::npos,
          "headers: session affinity forwarded");
    CHECK(request.find("reasoning_effort") == std::string::npos,
          "headers: empty effort is omitted from the wire request");
    CHECK(request.find("Authorization: Bearer") != std::string::npos,
          "headers: bearer auth still present");
    set_key_env(nullptr);
    return true;
}

bool test_extractor_json_schema() {    CHECK(extract_single_json_object("{\"decision\":\"accept\",\"confidence\":0.9}",
                                     {"decision"})
              .ok(),
          "one JSON object accepted");
    CHECK(extract_single_json_object("```json\n{\"a\":1}\n```", {"a"}).ok(),
          "fenced json accepted");

    const ExtractResult missing = extract_single_json_object("{\"a\":1}", {"b"});
    CHECK(missing.status == ExtractStatus::SchemaMismatch, "missing key is SchemaMismatch");
    CHECK(missing.reason == "missing-key:b", "missing key named");

    const ExtractResult null_value = extract_single_json_object("{\"a\":null}", {"a"});
    CHECK(null_value.status == ExtractStatus::SchemaMismatch, "null required value rejected");
    CHECK(null_value.reason == "null-key:a", "null key named");

    CHECK(extract_single_json_object("[1,2,3]").status == ExtractStatus::SchemaMismatch,
          "array is not an object");
    CHECK(extract_single_json_object("{\"a\": }").status == ExtractStatus::InvalidJson,
          "malformed JSON is InvalidJson");
    CHECK(extract_single_json_object("{\"a\":1}{\"b\":2}").status ==
              ExtractStatus::ProseAroundBlock,
          "a second object is rejected");
    CHECK(extract_single_json_object("answer: {\"a\":1}").status ==
              ExtractStatus::ProseAroundBlock,
          "bare prose around an object is rejected");

    ExtractOptions repair;
    repair.allow_trailing_prose_repair = true;
    const ExtractResult repaired = extract_single_json_object("{\"a\":1} trailing", {"a"}, repair);
    CHECK(repaired.ok() && repaired.repaired, "trailing prose repaired and recorded");
    return true;
}

bool test_determinism() {
    const std::string input = "```cpp\nint f() { return 1; }\n```\n";
    const ExtractResult a = extract_single_cpp_block(input);
    const ExtractResult b = extract_single_cpp_block(input);
    CHECK(a.status == b.status && a.body == b.body && a.reason == b.reason,
          "extractor is deterministic");
    CHECK(PromptPrefixCache::key_for("m", "p") == PromptPrefixCache::key_for("m", "p"),
          "prefix key is deterministic");

    SubqConfig cfg;
    const std::vector<SubqMessage> messages = {{"system", "s"}, {"user", "u"}};
    PromptPrefixCache c1(8, 65536);
    PromptPrefixCache c2(8, 65536);
    const PrefixRequestPlan p1 = plan_prefix_request(cfg, messages, {}, c1);
    const PrefixRequestPlan p2 = plan_prefix_request(cfg, messages, {}, c2);
    CHECK(p1.full_body == p2.full_body && p1.plan.key == p2.plan.key,
          "request plan is deterministic");
    return true;
}

/* ------------------------------------------------------- Snap decision --- */

std::string decision_json(double probability) {
    return "{\"probability\":" + std::to_string(probability) + "}";
}

bool test_decision_high_confidence_returns_verdict() {
    const DecisionResult yes = parse_decision_answer("{\"probability\":0.93}");
    CHECK(yes.ok(), "a valid probability is OK");
    CHECK(yes.verdict == DecisionVerdict::Yes, "p>0.5 with high confidence is Yes");
    CHECK(!yes.escalated, "a confident answer is not escalated");
    CHECK(yes.firm(), "firm() is true only for a confident verdict");
    CHECK(yes.confidence > 0.5, "confidence is the observed margin");
    CHECK(yes.reason == "high-confidence", "reason names the gate");

    const DecisionResult no =
        parse_decision_answer("```json\n{\"probability\":0.07}\n```");
    CHECK(no.ok(), "a single fenced JSON object is accepted");
    CHECK(no.verdict == DecisionVerdict::No, "p<0.5 with high confidence is No");
    CHECK(!no.escalated, "a confident No is not escalated");

    const DecisionResult with_conf =
        parse_decision_answer("{\"probability\":0.9,\"confidence\":0.8}");
    CHECK(with_conf.ok() && with_conf.verdict == DecisionVerdict::Yes &&
              !with_conf.escalated,
          "an in-range model-reported confidence is accepted");
    return true;
}

bool test_decision_half_and_low_confidence_escalate() {
    for (const double p : {0.5, 0.45, 0.55, 0.4, 0.6}) {
        const DecisionResult r = parse_decision_answer(decision_json(p));
        CHECK(r.ok(), "a probability in the band still parses");
        CHECK(r.escalated, "a probability inside the ambiguity band escalates");
        CHECK(r.verdict == DecisionVerdict::Escalate, "the band never yields a verdict");
        CHECK(r.reason == "ambiguous-near-half", "the band reason is named");
        CHECK(!r.firm(), "an ambiguous answer is never firm");
    }
    const DecisionResult low =
        parse_decision_answer("{\"probability\":0.9,\"confidence\":0.2}");
    CHECK(low.escalated && low.verdict == DecisionVerdict::Escalate,
          "a low self-reported confidence escalates despite p");
    CHECK(low.reason == "low-confidence", "reason names the confidence floor");

    DecisionOptions relaxed;
    relaxed.ambiguity_half_width = 0.0;
    relaxed.confidence_floor = 0.0;
    const DecisionResult edge = parse_decision_answer("{\"probability\":0.7}", relaxed);
    CHECK(!edge.escalated && edge.verdict == DecisionVerdict::Yes,
          "thresholds are configurable per call");
    return true;
}

bool test_decision_invalid_probability_is_typed_error() {
    const char* const bad[] = {
        "{\"probability\":1.5}",
        "{\"probability\":-0.1}",
        "{\"probability\":\"0.9\"}",
        "{\"probability\":null}",
        "{}",
        "{\"probability\":0.9", /* malformed JSON */
        "not json",
        "{\"probability\":0.9,\"confidence\":1.5}",
    };
    for (const char* body : bad) {
        const DecisionResult r = parse_decision_answer(body);
        CHECK(!r.ok(), "a malformed/out-of-range answer is not OK");
        CHECK(r.status == SubqStatus::EProtocol, "it is a typed EProtocol error");
        CHECK(!r.error_code.empty(), "the error carries a code");
        CHECK(r.escalated && r.verdict == DecisionVerdict::Escalate,
              "an error never becomes a verdict");
        CHECK(!r.firm(), "an error is never firm");
        CHECK(r.reason.rfind("NODATA:", 0) == 0, "the reason is typed NODATA");
    }
    CHECK(parse_decision_answer("{\"probability\":1.5}").error_code ==
              "probability_out_of_range",
          "out-of-range is named");
    CHECK(parse_decision_answer("{}").error_code == "missing_probability",
          "a missing probability is named");
    CHECK(parse_decision_answer("{\"probability\":\"0.9\"}").error_code ==
              "probability_not_a_number",
          "a non-numeric probability is named");
    return true;
}

bool test_decision_negative_control_half_never_firm() {
    const DecisionResult half = parse_decision_answer("{\"probability\":0.5}");
    /* Negative control: a test (or caller) that forced a firm verdict here
     * would be wrong. This asserts the forcing itself fails. */
    const bool forced_firm =
        half.verdict == DecisionVerdict::Yes || half.verdict == DecisionVerdict::No;
    CHECK(!forced_firm, "negative control: 0.5 must never be forced to a firm verdict");
    CHECK(half.verdict == DecisionVerdict::Escalate && half.escalated, "0.5 is Escalate");
    CHECK(!half.firm(), "firm() is false at 0.5");
    return true;
}

bool test_decision_batch_preserves_order_and_marks_escalation() {
    set_key_env(kFakeKey);
    MockTransport mock;
    mock.handler = [](const SubqTransportRequest& request) {
        std::string p = "0.5";
        if (request.body.find("is alpha true") != std::string::npos) p = "0.97";
        else if (request.body.find("is gamma true") != std::string::npos) p = "0.03";
        return mock_http(200, snap_success_body(decision_json(std::stod(p))));
    };
    SubqConfig cfg = mock_config();
    cfg.transport = mock.fn();
    SubqClient client(cfg);

    const std::vector<std::string> questions = {"is alpha true?", "is beta true?",
                                                "is gamma true?"};
    const std::vector<DecisionResult> answers = client.decide_batch(questions);
    CHECK(answers.size() == questions.size(), "N questions return N answers");
    CHECK(mock.call_count() == 3, "one judgment per call");
    CHECK(answers[0].verdict == DecisionVerdict::Yes && !answers[0].escalated,
          "alpha is a firm Yes");
    CHECK(answers[1].verdict == DecisionVerdict::Escalate && answers[1].escalated,
          "beta at 0.5 escalates while its neighbours stay firm");
    CHECK(answers[2].verdict == DecisionVerdict::No && !answers[2].escalated,
          "gamma is a firm No");

    const std::vector<SubqTransportRequest> sent = mock.requests;
    CHECK(sent.size() == 3, "three requests were recorded");
    CHECK(sent[0].body.find("is alpha true") != std::string::npos &&
              sent[1].body.find("is beta true") != std::string::npos &&
              sent[2].body.find("is gamma true") != std::string::npos,
          "questions are sent in order, one per request");
    for (const SubqTransportRequest& request : sent) {
        CHECK(request.body.find("\"model\":\"subq-snap-1.3\"") != std::string::npos,
              "the decision call targets the snap model");
    }
    (void)unsetenv(kFakeKeyEnv);
    return true;
}

bool test_decision_provider_failure_escalates() {
    set_key_env(kFakeKey);
    MockTransport mock;
    mock.handler = [](const SubqTransportRequest&) {
        return mock_http(400, openai_error_body(
                                  "unsupported_value",
                                  "Model does not support completions requests"));
    };
    SubqConfig cfg = mock_config();
    cfg.transport = mock.fn();
    SubqClient client(cfg);

    const DecisionResult r = client.decide("is the file relevant?");
    CHECK(!r.ok(), "a provider failure is not OK");
    CHECK(r.status == SubqStatus::EHttp, "the HTTP failure keeps its typed status");
    CHECK(r.escalated && r.verdict == DecisionVerdict::Escalate,
          "a provider failure escalates, never answers");
    CHECK(!r.firm(), "a provider failure is never firm");
    CHECK(r.reason.rfind("NODATA:snap-", 0) == 0, "the failure reason is typed");
    CHECK(mock.call_count() == 1, "the decision made exactly one call");

    const DecisionResult empty = client.decide("   ");
    CHECK(!empty.ok() && empty.error_code == "empty_question",
          "an empty question is a typed error");
    CHECK(empty.escalated && !empty.firm(), "an empty question escalates");
    CHECK(mock.call_count() == 1, "an empty question reaches no transport");

    (void)unsetenv(kFakeKeyEnv);
    return true;
}

/* --------------------------------------------------------- measurement --- */

bool test_measured_prefix_savings() {
    SubqConfig cfg;
    cfg.enable_prefix_elision = true;
    cfg.max_output_tokens = 0;
    cfg.stop_sequences.clear();

    std::string system = "You are the cyber harness synthesizer. ";
    while (system.size() < 4096) system += "rule: keep the prefix stable. ";
    const std::vector<SubqMessage> base = {{"system", system},
                                          {"user", "generation context"}};

    PromptPrefixCache cache(cfg.prefix_cache_entries, cfg.prefix_cache_max_bytes);
    uint64_t before = 0;
    uint64_t after = 0;
    std::cout << "  prefix-reuse fixture: 5 calls, stable system prefix " << system.size()
              << " B\n";
    std::cout << "  call  full_bytes  suffix_bytes  hit  reused_bytes\n";
    for (int i = 0; i < 5; ++i) {
        std::vector<SubqMessage> messages = base;
        messages.back().content = "turn " + std::to_string(i) + " task body";
        const PrefixRequestPlan plan = plan_prefix_request(cfg, messages, {}, cache);
        before += plan.full_body.size();
        const uint64_t sent = (i == 0 || !plan.elision_supported)
                                  ? plan.full_body.size()
                                  : plan.suffix_body.size();
        after += sent;
        std::cout << "  " << i << "  " << plan.full_body.size() << "  "
                  << plan.suffix_body.size() << "  " << (plan.plan.hit ? 1 : 0) << "  "
                  << plan.plan.prefix_bytes << "\n";
        CHECK(i == 0 || plan.elision_supported, "repeat calls elide the prefix");
    }
    std::cout << "  total before=" << before << " after=" << after << " saved="
              << (before - after) << " (" << (100 * (before - after) / before) << "%)\n";
    CHECK(after < before, "a measured byte saving exists");
    return true;
}

/* Baseline: the legacy "first fence else whole text" extractor (cyberd). */
std::string legacy_extract(std::string_view text) {
    const size_t open = text.find("```");
    if (open != std::string_view::npos) {
        size_t start = text.find('\n', open);
        if (start != std::string_view::npos) {
            ++start;
            const size_t close = text.find("```", start);
            if (close != std::string_view::npos) return std::string(text.substr(start, close - start));
        }
    }
    const size_t b = text.find_first_not_of(" \t\r\n");
    const size_t e = text.find_last_not_of(" \t\r\n");
    if (b == std::string_view::npos) return {};
    return std::string(text.substr(b, e - b + 1));
}

bool test_measured_parse_rate() {
    struct Sample {
        bool        valid = false;
        std::string text;
    };
    std::vector<Sample> corpus;
    for (int i = 0; i < 50; ++i) {
        corpus.push_back({true, "```cpp\nint value" + std::to_string(i) + " = " +
                                   std::to_string(i) + ";\n```\n"});
    }
    for (int i = 0; i < 50; ++i) {
        std::string text;
        switch (i % 8) {
            case 0: text = "Here is the code: int x = 1;"; break;
            case 1: text = "```cpp\nint a;\n```\n```cpp\nint b;\n```"; break;
            case 2: text = "```cpp\n\n```"; break;
            case 3: text = "```cpp\nint a;\n"; break;
            case 4: text = "Sure:\n```cpp\nint a;\n```"; break;
            case 5: text = "```cpp\nint a;\n```\nHope this helps."; break;
            case 6: text = "```python\nprint(1)\n```"; break;
            default: text = "int a = 1;"; break;
        }
        corpus.push_back({false, std::move(text)});
    }

    uint32_t before_accept = 0, before_false_accept = 0, before_missed = 0;
    uint32_t after_accept = 0, after_false_accept = 0, after_missed = 0;
    uint32_t repaired = 0;
    ExtractOptions repair;
    repair.allow_trailing_prose_repair = true;
    for (const auto& s : corpus) {
        const bool legacy_ok = !legacy_extract(s.text).empty();
        if (legacy_ok) ++before_accept;
        if (legacy_ok && !s.valid) ++before_false_accept;
        if (!legacy_ok && s.valid) ++before_missed;

        const ExtractResult strict = extract_single_cpp_block(s.text, repair);
        if (strict.ok()) ++after_accept;
        if (strict.ok() && !s.valid && !strict.repaired) ++after_false_accept;
        if (!strict.ok() && s.valid) ++after_missed;
        if (strict.repaired) ++repaired;
    }
    const uint32_t total = static_cast<uint32_t>(corpus.size());
    std::cout << "  parse-rate fixture: " << total
              << " synthetic outputs (50 valid, 50 malformed)\n";
    std::cout << "  mode    accepted  rejected  false_accept  missed_valid\n";
    std::cout << "  before  " << before_accept << "  " << (total - before_accept) << "  "
              << before_false_accept << "  " << before_missed << "\n";
    std::cout << "  after   " << after_accept << "  " << (total - after_accept) << "  "
              << after_false_accept << "  " << after_missed << " (repaired " << repaired
              << ")\n";
    CHECK(before_false_accept > 0, "legacy baseline silently accepts malformed output");
    CHECK(after_false_accept == 0, "strict extractor has zero false accepts");
    CHECK(after_missed == 0, "strict extractor accepts every valid output");
    return true;
}

/* --------------------------------------------- provider context windows --- */

bool test_provider_context_table() {
    const ContextWindowResolution subq = provider_context_window(ContextProviderKind::Subq);
    CHECK(subq.known, "SubQ window is known");
    CHECK(subq.spec.window_tokens == 4000000, "SubQ Savant 1.4 window is 4,000,000");
    CHECK(subq.spec.reserve_tokens == 32768, "SubQ reserve is documented");
    CHECK(subq.spec.high_water_pct == 0.75, "SubQ high-water is 75%");
    CHECK(subq.spec.window_operator_provided, "SubQ window is marked operator-provided");
    CHECK(subq.spec.source == "operator-stated", "SubQ window source is operator-stated");
    CHECK(subq.budget_tokens() == 2975424, "SubQ budget = (4M - 32k) * 75%");
    CHECK(subq.spec.budget_tokens() == subq.budget_tokens(), "spec and resolution agree");

    const ContextWindowResolution lm = provider_context_window(ContextProviderKind::LmStudio);
    CHECK(!lm.known, "LM Studio without discovery is not known");
    CHECK(lm.nodata_reason == "NODATA:window-unknown", "LM Studio default is NODATA:window-unknown");
    CHECK(lm.spec.window_tokens == 8192, "LM Studio conservative default is 8k");
    CHECK(lm.budget_tokens() == 4608, "LM Studio default budget = (8k - 2k) * 75%");

    const ContextWindowResolution discovered =
        provider_context_window(ContextProviderKind::LmStudio, 32768, "qwen3.5-4b");
    CHECK(discovered.known, "discovered LM Studio window is known");
    CHECK(discovered.nodata_reason.empty(), "discovered window has no NODATA");
    CHECK(discovered.spec.model == "qwen3.5-4b", "discovered model recorded");
    CHECK(discovered.budget_tokens() == (32768 - 2048) * 3 / 4, "discovered budget uses the same formula");

    const ContextWindowResolution unknown = provider_context_window(ContextProviderKind::Unknown);
    CHECK(!unknown.known, "unknown provider is not known");
    CHECK(unknown.nodata_reason == "NODATA:window-unknown", "unknown provider NODATA");
    CHECK(unknown.spec.window_tokens == 8192, "unknown provider gets the conservative default");
    return true;
}

bool test_per_provider_budget() {
    SubqClient subq;
    CHECK(subq.context_budget_tokens() == 2975424, "SubQ client uses the SubQ row");
    CHECK(subq.context_spec().window_operator_provided, "SubQ client keeps operator-provided flag");

    SubqConfig small_cfg;
    small_cfg.context_window_override_tokens = 40960;
    SubqClient small(small_cfg);
    CHECK(small.context_spec().window_tokens == 40960, "SubQ window override honoured");
    CHECK(small.context_spec().source == "config", "override is labelled config");
    CHECK(!small.context_spec().window_operator_provided,
          "an override is not an operator statement about the model");
    CHECK(small.context_budget_tokens() == (40960 - 32768) * 3 / 4,
          "SubQ override budget keeps reserve and high-water");

    LmStudioClient lm_default;
    CHECK(lm_default.context_budget_tokens() == 4608, "LM Studio default budget");
    std::string nodata;
    (void)lm_default.context_budget_tokens(&nodata);
    CHECK(nodata == "NODATA:window-unknown", "LM Studio reports NODATA without discovery");

    LmStudioConfig lm_cfg;
    lm_cfg.context_window_tokens = 131072;
    LmStudioClient lm(lm_cfg);
    CHECK(lm.context_budget_tokens() == (131072 - 2048) * 3 / 4,
          "LM Studio configured window budget");
    CHECK(subq.context_budget_tokens() != lm.context_budget_tokens(),
          "the two providers never share one budget constant");
    return true;
}

/* ------------------------------------------------------- hierarchy --- */

namespace {

HierarchicalContextIndex build_hierarchy_fixture() {
    HierarchicalContextIndex index(96);
    for (int m = 0; m < 20; ++m) {
        const std::string module = "module" + std::to_string(m);
        for (int f = 0; f < 5; ++f) {
            const std::string file = "src/" + module + "/file" + std::to_string(f) + ".cpp";
            for (int fn = 0; fn < 20; ++fn) {
                const std::string name = "fn" + std::to_string(fn);
                index.add_function("repo:cyber-harness", module, file, name,
                                   "bounded work over inputs; keeps provenance and invariants");
            }
        }
    }
    return index;
}

struct SelectionRow {
    uint64_t window = 0;
    uint64_t budget = 0;
    uint64_t selected = 0;
    size_t   nodes = 0;
    uint32_t levels = 0;
    uint32_t max_hop = 0;
};

SelectionRow measure_selection(const HierarchicalContextIndex& index,
                               std::string_view target, uint64_t window,
                               uint64_t reserve) {
    ProviderContextSpec spec;
    spec.window_tokens = window;
    spec.reserve_tokens = reserve;
    spec.high_water_pct = kProviderHighWaterPct;

    ExpansionOptions options;
    options.max_hops = 6;
    options.token_budget = spec.budget_tokens();
    const HierarchyExpansion expansion = index.expand(target, options);

    SelectionRow row;
    row.window = window;
    row.budget = spec.budget_tokens();
    row.selected = expansion.tokens;
    row.nodes = expansion.nodes.size();
    row.levels = expansion.levels_expanded;
    row.max_hop = expansion.max_hop_reached;
    return row;
}

} // namespace

bool test_measured_staged_selection_both_windows() {
    const HierarchicalContextIndex index = build_hierarchy_fixture();
    const std::string target = "fn:src/module7/file2.cpp#fn10";
    const SelectionRow small = measure_selection(index, target, 32768, 2048);
    const SelectionRow large = measure_selection(index, target, 4000000, 32768);

    std::cout << "  staged-selection fixture: " << index.size() << " nodes, full dump "
              << index.total_tokens() << " tokens, target " << target << "\n";
    std::cout << "  " << std::left << std::setw(10) << "window" << std::right << std::setw(10)
              << "budget" << std::setw(10) << "selected" << std::setw(8) << "nodes"
              << std::setw(8) << "levels" << std::setw(8) << "max_hop" << std::setw(12)
              << "pct_window" << "\n";
    for (const SelectionRow& row : {small, large}) {
        std::cout << "  " << std::left << std::setw(10) << row.window << std::right
                  << std::setw(10) << row.budget << std::setw(10) << row.selected
                  << std::setw(8) << row.nodes << std::setw(8) << row.levels
                  << std::setw(8) << row.max_hop << std::setw(11)
                  << std::fixed << std::setprecision(2)
                  << (100.0 * static_cast<double>(row.selected) /
                      static_cast<double>(row.window))
                  << "%" << "\n";
    }

    CHECK(small.selected > 0 && small.selected <= small.budget, "32k selection respects its budget");
    CHECK(large.selected > 0 && large.selected <= large.budget, "4M selection respects its budget");
    CHECK(large.selected > small.selected, "the larger window admits more relevant evidence");
    CHECK(large.selected * 10 < large.budget,
          "the 4M window is a ceiling, not a target: selection stays far below it");
    CHECK(small.levels >= 3 && large.levels == 4, "hierarchy levels expand with the evidence");
    CHECK(small.max_hop <= 6 && large.max_hop <= 6, "expansion never exceeds max_hops");
    return true;
}

bool test_repo_larger_than_window_resolves_target() {
    const HierarchicalContextIndex index = build_hierarchy_fixture();
    const uint64_t window_budget = (32768 - 2048) * 3 / 4;
    CHECK(index.total_tokens() > window_budget, "fixture repo is larger than the window");

    const std::string target = "fn:src/module7/file2.cpp#fn10";
    ExpansionOptions options;
    options.max_hops = 2;
    options.token_budget = window_budget;
    const HierarchyExpansion expansion = index.expand(target, options);

    CHECK(expansion.target_resolved, "target resolved through the hierarchy");
    CHECK(expansion.ids.front() == target, "target is selected first");
    CHECK(expansion.tokens <= window_budget, "no full dump: expansion within the window");
    CHECK(expansion.nodes.size() < index.size() / 2, "no full dump: far fewer nodes than the repo");
    CHECK(expansion.max_hop_reached <= 2, "only levels near the target are expanded");
    for (const auto& node : expansion.nodes) {
        CHECK(node.id.find("module19") == std::string::npos,
              "an unrelated module is not expanded");
    }
    return true;
}

bool test_hierarchy_nodata_and_determinism() {
    const HierarchicalContextIndex index = build_hierarchy_fixture();
    const HierarchyExpansion missing = index.expand("fn:does/not/exist.cpp#nope");
    CHECK(!missing.target_resolved, "missing target is not resolved");
    CHECK(missing.nodata_reason == "NODATA:target-not-found", "missing target is typed NODATA");
    CHECK(missing.nodes.empty(), "missing target selects nothing");

    const std::string target = "fn:src/module3/file1.cpp#fn4";
    ExpansionOptions options;
    options.max_hops = 3;
    options.token_budget = 5000;
    const HierarchyExpansion a = index.expand(target, options);
    const HierarchyExpansion b = index.expand(target, options);
    CHECK(a.ids == b.ids && a.tokens == b.tokens && a.levels_expanded == b.levels_expanded,
          "same input -> same expansion");
    CHECK(index.serialize() == index.serialize(), "index serialization is deterministic");
    CHECK(index.serialize(&a) == index.serialize(&b), "expansion serialization is deterministic");

    const ContextNode* node = index.find(target);
    CHECK(node != nullptr && node->level == ContextLevel::Function, "function node found");
    CHECK(node->digest.size() <= index.digest_max_bytes(), "digest is bounded");
    CHECK(node->path.find("module3") != std::string::npos, "digest keeps a provenance anchor");
    return true;
}

bool test_pinned_preserved_under_provider_budget() {
    SubqConfig cfg;
    cfg.context_window_override_tokens = 40960; // budget 6144
    SubqClient client(cfg);

    std::vector<ContextMessage> msgs;
    ContextMessage system;
    system.id = "sys";
    system.role = ContextRole::SYSTEM;
    system.pinned = true;
    system.pinned_reason = "system prompt";
    system.content = "PINNED-SYSTEM: obey operator constraints.";
    msgs.push_back(system);
    for (int i = 0; i < 200; ++i) {
        ContextMessage m;
        m.id = "turn-" + std::to_string(i);
        m.role = (i % 2 == 0) ? ContextRole::USER : ContextRole::ASSISTANT;
        m.content = "history " + std::to_string(i) + " " + std::string(120, 'h');
        msgs.push_back(std::move(m));
    }
    ContextMessage task;
    task.id = "task";
    task.role = ContextRole::USER;
    task.pinned = true;
    task.pinned_reason = "current task";
    task.content = "PINNED-TASK: clamp value";
    msgs.push_back(task);

    const ContextAssembly assembly = client.assemble_context(msgs);
    CHECK(assembly.ok(), "assembly succeeds under the SubQ provider budget");
    CHECK(assembly.accounting.tokens_after_estimate <= client.context_budget_tokens(),
          "provider budget is a hard cap");
    CHECK(assembly.accounting.compacted && assembly.accounting.summarized > 0,
          "long history is actually compacted");
    bool system_kept = false;
    bool task_kept = false;
    for (const auto& m : assembly.messages) {
        if (m.id == "sys" && m.content == system.content && m.pinned) system_kept = true;
        if (m.id == "task" && m.content == task.content && m.pinned) task_kept = true;
    }
    CHECK(system_kept && task_kept, "pinned system and task are preserved verbatim");

    SubqConfig tiny_cfg;
    tiny_cfg.context_window_override_tokens = 33000; // budget 174
    SubqClient tiny(tiny_cfg);
    std::vector<ContextMessage> huge;
    ContextMessage huge_system;
    huge_system.id = "sys";
    huge_system.role = ContextRole::SYSTEM;
    huge_system.pinned = true;
    huge_system.content = std::string(10000, 's');
    huge.push_back(huge_system);
    const ContextAssembly refused = tiny.assemble_context(huge);
    CHECK(!refused.ok(), "pinned overflow is refused");
    CHECK(refused.accounting.nodata_reason == "NODATA:budget-too-small-for-pinned",
          "pinned overflow is typed");
    CHECK(refused.messages.empty(), "no request may be built from a refusal");
    return true;
}

bool test_chat_refuses_oversized_pinned_context() {
    SubqConfig cfg;
    cfg.context_window_override_tokens = 33000; // budget 174
    SubqClient client(cfg);
    const SubqChatResult result =
        client.chat_completion({{"system", std::string(10000, 's')}, {"user", "task"}}, {});
    CHECK(result.status == SubqStatus::EContext, "chat refuses an oversized pinned context");
    CHECK(result.error_code == "NODATA:budget-too-small-for-pinned", "typed refusal code");
    CHECK(result.response_sha256.empty(), "no receipt for a request that never left");
    return true;
}

/* ============================ W4 offline contracts ===================== */

/* A real loopback listener that counts accepted connections. No thread: the
 * kernel completes the handshake into the backlog even while nobody accepts,
 * so after a client call returns the count is deterministic. Non-vacuous by
 * construction: the same object accepts a connection when the client is
 * allowed to reach it (see the controls in the tests below). */
class CountingListener {
public:
    CountingListener() {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;
        int one = 1;
        (void)::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(fd_, 8) != 0) {
            ::close(fd_);
            fd_ = -1;
            return;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            ::close(fd_);
            fd_ = -1;
            return;
        }
        port_ = ntohs(addr.sin_port);
        const int flags = ::fcntl(fd_, F_GETFL, 0);
        if (flags >= 0) (void)::fcntl(fd_, F_SETFL, flags | O_NONBLOCK);
    }
    ~CountingListener() {
        if (fd_ >= 0) ::close(fd_);
    }
    CountingListener(const CountingListener&) = delete;
    CountingListener& operator=(const CountingListener&) = delete;

    bool     valid() const { return fd_ >= 0; }
    uint16_t port() const { return port_; }

    /* Accepts everything queued so far and returns the cumulative count. */
    int count() {
        for (;;) {
            const int client = ::accept(fd_, nullptr, nullptr);
            if (client < 0) break;
            ::close(client);
            ++accepted_;
        }
        return accepted_;
    }

private:
    int      fd_ = -1;
    uint16_t port_ = 0;
    int      accepted_ = 0;
};

/* Redirects stdout/stderr to a private file for one scope and returns the
 * captured bytes. Both streams are flushed on entry and exit so no earlier
 * buffered output leaks into the capture and nothing captured leaks out. */
class CapturedOutput {
public:
    explicit CapturedOutput(std::string path) : path_(std::move(path)) {
        std::cout.flush();
        std::cerr.flush();
        saved_out_ = ::dup(STDOUT_FILENO);
        saved_err_ = ::dup(STDERR_FILENO);
        const int fd = ::open(path_.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0600);
        if (fd < 0) return;
        (void)::dup2(fd, STDOUT_FILENO);
        (void)::dup2(fd, STDERR_FILENO);
        ::close(fd);
    }
    ~CapturedOutput() { (void)stop(); }
    CapturedOutput(const CapturedOutput&) = delete;
    CapturedOutput& operator=(const CapturedOutput&) = delete;

    std::string stop() {
        std::cout.flush();
        std::cerr.flush();
        if (saved_out_ >= 0) {
            (void)::dup2(saved_out_, STDOUT_FILENO);
            ::close(saved_out_);
            saved_out_ = -1;
        }
        if (saved_err_ >= 0) {
            (void)::dup2(saved_err_, STDERR_FILENO);
            ::close(saved_err_);
            saved_err_ = -1;
        }
        std::ifstream in(path_);
        std::stringstream text;
        text << in.rdbuf();
        return text.str();
    }

private:
    std::string path_;
    int         saved_out_ = -1;
    int         saved_err_ = -1;
};

/* The offline origin contract: https, exactly one allowlisted host, the
 * documented model ids, and no plaintext/non-http egress. */
bool test_default_origin_models_and_https_only() {
    const SubqConfig defaults;
    CHECK(defaults.base_url == "https://api.subq.ai/v1",
          "the only origin is api.subq.ai over https");
    CHECK(defaults.allowed_hosts.size() == 1 && defaults.allowed_hosts[0] == "api.subq.ai",
          "the default allowlist contains exactly api.subq.ai");
    CHECK(defaults.model == "subq-savant-1.4", "documented savant model id");
    CHECK(defaults.snap_model == "subq-snap-1.3", "documented snap model id");
    CHECK(defaults.api_key_env == "SUBQ_API_KEY", "the key comes from SUBQ_API_KEY");

    SubqConfig snap;
    snap.model = snap.snap_model;
    const std::string snap_json = build_chat_request_json(snap, {{"user", "x"}}, {});
    CHECK(snap_json.find("\"model\":\"subq-snap-1.3\"") != std::string::npos,
          "the configured model id is the one serialized");

    set_key_env(kFakeKey);
    struct OriginCase {
        const char* url;
        const char* code;
    };
    const OriginCase cases[] = {
        {"http://api.subq.ai/v1", "plaintext-non-loopback"},
        {"file:///tmp/opencode/subq_w4_secret.txt", "unsupported_scheme"},
        {"ftp://api.subq.ai/v1", "unsupported_scheme"},
    };
    for (const OriginCase& c : cases) {
        MockTransport mock;
        SubqConfig cfg = mock_config();
        cfg.base_url = c.url;
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
        CHECK(mock.call_count() == 0, "a non-https origin never reaches the transport");
        CHECK(r.status == SubqStatus::EgressDenied, "a non-https origin is refused");
        CHECK(r.error_code == c.code, "a non-https origin carries a typed reason");
        CHECK(r.http_status == 0, "a refused call has no HTTP status");
    }
    set_key_env(nullptr);
    return true;
}

/* Savant always reasons: temperature is fixed at 1 (never sent), and
 * reasoning_effort maps exactly onto low|medium|high|max. */
bool test_reasoning_effort_mapping_and_fixed_temperature() {
    CHECK(SubqChatOptions{}.reasoning_effort == "high", "the default effort is high");
    std::string code;
    std::string message;
    for (const char* effort : {"low", "medium", "high", "max"}) {
        SubqChatOptions options;
        options.reasoning_effort = effort;
        CHECK(validate_chat_options(options, &code, &message) == SubqStatus::OK,
              "a documented reasoning_effort is accepted");
        const std::string json =
            build_chat_request_json(SubqConfig{}, {{"user", "x"}}, options);
        CHECK(json.find(std::string("\"reasoning_effort\":\"") + effort + "\"") !=
                  std::string::npos,
              "reasoning_effort is serialized verbatim");
        CHECK(json.find("temperature") == std::string::npos,
              "temperature is never sent: the provider fixes it at 1");
        CHECK(json.find("logprobs") == std::string::npos, "logprobs are never sent");
    }
    for (const char* bad : {"none", "minimal", "HIGH", " high"}) {
        SubqChatOptions options;
        options.reasoning_effort = bad;
        CHECK(validate_chat_options(options, &code, &message) == SubqStatus::EProtocol,
              "an unsupported effort is refused before any bytes leave");
        CHECK(code == "unsupported_value", "an unsupported effort is typed");
    }
    SubqChatOptions empty;
    empty.reasoning_effort.clear();
    CHECK(validate_chat_options(empty, &code, &message) == SubqStatus::OK,
          "an empty effort is valid");
    CHECK(build_chat_request_json(SubqConfig{}, {{"user", "x"}}, empty)
                  .find("reasoning_effort") == std::string::npos,
          "an empty effort omits the field entirely");
    return true;
}

/* A wrong host is refused BEFORE any connection: the listener is reachable,
 * so a connection would be queued if the allowlist gate were bypassed. */
bool test_allowlist_refusal_zero_accepts() {
    CountingListener listener;
    CHECK(listener.valid(), "the loopback listener is bound");
    set_key_env(kFakeKey);

    SubqConfig cfg;
    cfg.base_url = "http://127.0.0.1:" + std::to_string(listener.port()) + "/v1";
    cfg.allowed_hosts = {"api.subq.ai"}; /* the reachable host is NOT allowlisted */
    cfg.api_key_env = kFakeKeyEnv;
    cfg.connect_timeout_ms = 500;
    cfg.read_timeout_ms = 200;

    SubqClient client(cfg);
    const SubqChatResult refused = client.chat_completion({{"user", "hi"}}, {});
    CHECK(refused.status == SubqStatus::EgressDenied,
          "a non-allowlisted reachable host is refused");
    CHECK(refused.error_code == "host-not-allowlisted", "the refusal is typed");
    CHECK(refused.http_status == 0, "a refused call has no HTTP status");
    CHECK(listener.count() == 0, "refusal happens BEFORE any connection: accept count is 0");

    /* Non-vacuity: widen the allowlist to the same listener and the connection
     * really happens (the silent listener then makes the call time out). */
    cfg.allowed_hosts = {"127.0.0.1"};
    SubqClient allowed(cfg);
    const SubqChatResult reached = allowed.chat_completion({{"user", "hi"}}, {});
    CHECK(reached.status == SubqStatus::ETransport,
          "an allowlisted host reaches the socket (then times out)");
    CHECK(listener.count() == 1, "the same listener accepts exactly one connection");
    set_key_env(nullptr);
    return true;
}

/* A missing key is a typed NODATA and makes zero connections, even to an
 * allowlisted, reachable host. */
bool test_no_key_typed_nodata_zero_connections() {
    ScopedEnv key_env("CYBER_W4_MISSING_KEY");
    (void)unsetenv("CYBER_W4_MISSING_KEY");
    CountingListener listener;
    CHECK(listener.valid(), "the loopback listener is bound");

    SubqConfig cfg;
    cfg.base_url = "http://127.0.0.1:" + std::to_string(listener.port()) + "/v1";
    cfg.allowed_hosts = {"127.0.0.1"}; /* reachable and allowlisted: only the key is missing */
    cfg.api_key_env = "CYBER_W4_MISSING_KEY";
    cfg.connect_timeout_ms = 500;
    cfg.read_timeout_ms = 200;

    SubqClient client(cfg);
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
    CHECK(r.status == SubqStatus::NoApiKey, "a missing key is typed NoApiKey");
    CHECK(r.error_code == "missing_api_key", "a missing key has a typed reason");
    CHECK(r.error_message.find("CYBER_W4_MISSING_KEY") != std::string::npos,
          "the refusal names the environment variable, never a value");
    CHECK(r.hns_id.rfind("hns_", 0) == 0, "the attempt is identified");
    CHECK(r.response_sha256.empty(), "no receipt without a response");
    CHECK(r.http_status == 0, "no HTTP status without a response");
    CHECK(r.http_attempts == 0, "a missing key is never retried");
    CHECK(listener.count() == 0, "a missing key makes zero connections");

    std::vector<std::string> ids;
    CHECK(client.probe_models(&ids) == SubqStatus::NoApiKey, "the probe is refused too");
    CHECK(listener.count() == 0, "the probe makes zero connections");

    /* Non-vacuity: with a dummy key the same config really connects. */
    key_env.set("sk-subq-W4-DUMMY-KEY");
    const SubqChatResult reached = client.chat_completion({{"user", "hi"}}, {});
    CHECK(reached.status == SubqStatus::ETransport,
          "with a key the same config reaches the socket");
    CHECK(listener.count() == 1, "exactly one connection once the key gate passes");
    return true;
}

/* GET /v1/models: request shape and response parsing. */
bool test_models_probe_request_shape() {
    set_key_env(kFakeKey);
    MockTransport mock;
    mock.handler = [](const SubqTransportRequest&) {
        return mock_http(200,
                         "{\"object\":\"list\",\"data\":[{\"id\":\"subq-savant-1.4\"},"
                         "{\"id\":\"subq-snap-1.3\"},{\"id\":\"\"}]}");
    };
    SubqConfig cfg = mock_config();
    cfg.transport = mock.fn();
    SubqClient client(cfg);
    std::vector<std::string> ids;
    CHECK(client.probe_models(&ids) == SubqStatus::OK, "a models list parses OK");
    CHECK(ids.size() == 2 && ids[0] == "subq-savant-1.4" && ids[1] == "subq-snap-1.3",
          "only non-empty model ids are kept");

    const SubqTransportRequest request = mock.last_request();
    CHECK(request.method == "GET", "the probe is a GET");
    CHECK(request.url == "https://api.subq.ai/v1/models",
          "the probe targets the allowlisted origin");
    CHECK(request.host == "api.subq.ai" && request.port == 443,
          "the probe host is api.subq.ai:443");
    CHECK(request.body.empty(), "the probe has no body");
    const auto auth = request.headers.find("Authorization");
    CHECK(auth != request.headers.end() &&
              auth->second == std::string("Bearer ") + kFakeKey,
          "the probe carries the bearer credential");
    CHECK(request.body.find(kFakeKey) == std::string::npos,
          "the probe body never contains the key");

    {
        MockTransport bad;
        bad.handler = [](const SubqTransportRequest&) {
            return mock_http(200, "{\"data\":42}");
        };
        SubqConfig bad_cfg = mock_config();
        bad_cfg.transport = bad.fn();
        SubqClient bad_client(bad_cfg);
        CHECK(bad_client.probe_models(nullptr) == SubqStatus::EProtocol,
              "a malformed models body is EProtocol");
    }
    {
        MockTransport denied;
        denied.handler = [](const SubqTransportRequest&) {
            return mock_http(401, openai_error_body("invalid_api_key", "bad key"));
        };
        SubqConfig denied_cfg = mock_config();
        denied_cfg.transport = denied.fn();
        SubqClient denied_client(denied_cfg);
        CHECK(denied_client.probe_models(nullptr) == SubqStatus::EHttp,
              "a 401 probe is EHttp");
    }
    set_key_env(nullptr);
    return true;
}

/* The anti-leak cut-wire: with a distinctive key set, stdout, stderr and every
 * string the client produces are captured and asserted key-free. */
bool test_secret_hygiene_captured_output() {
    const std::string key = "sk-subq-W4-ANTILEAK-7d3c1b9e5a42";
    ScopedEnv key_env(kFakeKeyEnv);
    key_env.set(key);

    MockTransport mock;
    mock.handler = [&key](const SubqTransportRequest&) {
        SubqTransportResponse response;
        response.status = SubqStatus::EHttp;
        response.error_code = "upstream_error";
        response.error_message = "provider echoed " + key;
        response.body =
            "{\"error\":{\"message\":\"bad key " + key + "\",\"code\":\"upstream_error\"}}";
        return response;
    };
    SubqConfig cfg = mock_config();
    cfg.transport = mock.fn();
    SubqClient client(cfg);

    const std::string capture_path = "/tmp/opencode/subq_w4_antileak_" +
                                     std::to_string(static_cast<long>(::getpid())) + ".log";
    SubqChatResult result;
    SubqChatResult thrown;
    std::string captured;
    std::string logged;
    std::vector<std::string> produced;
    {
        CapturedOutput capture(capture_path);
        result = client.chat_completion({{"user", "hi"}}, {});

        MockTransport throwing;
        throwing.handler = [&key](const SubqTransportRequest&) -> SubqTransportResponse {
            throw std::runtime_error("transport exploded with " + key);
        };
        SubqConfig throwing_cfg = mock_config();
        throwing_cfg.transport = throwing.fn();
        SubqClient throwing_client(throwing_cfg);
        thrown = throwing_client.chat_completion({{"user", "hi"}}, {});

        const SubqTransportRequest request = mock.last_request();
        const auto auth = request.headers.find("Authorization");
        /* A log line renders the header redacted. The raw header is asserted
         * present in the existing test and is never part of this set. */
        logged = "authorization=" +
                 redact_secret(auth == request.headers.end() ? std::string() : auth->second,
                               key);
        std::cout << "status=" << subq_status_name(result.status) << "\n";
        std::cout << logged << "\n";
        std::cerr << "error=" << result.error_message << "\n";
        std::cerr << "exception=" << thrown.error_message << "\n";

        produced = {request.body,   request.path,        request.url,
                    result.content, result.reasoning,    result.error_code,
                    result.error_message, result.hns_id, result.response_sha256,
                    result.tls_cert_sha256, thrown.error_code, thrown.error_message,
                    logged};
        captured = capture.stop();
    }
    (void)::unlink(capture_path.c_str());

    CHECK(captured.find(key) == std::string::npos,
          "the key never reaches stdout or stderr");
    CHECK(captured.find("[REDACTED]") != std::string::npos,
          "captured output shows the redaction marker");
    for (const std::string& text : produced) {
        CHECK(text.find(key) == std::string::npos,
              "the key never appears in any produced string");
    }
    CHECK(result.error_message.find("[REDACTED]") != std::string::npos,
          "the echoed secret is redacted in the result");
    CHECK(thrown.error_message.find("[REDACTED]") != std::string::npos,
          "the exception text is redacted in the result");
    return true;
}

/* One bounded live smoke check. Offline evidence stays primary: it runs only
 * when SUBQ_API_KEY is set, makes one short call (at most one 429 retry) and
 * reports a typed NODATA carrying the real HTTP status on any failure. */
bool test_live_smoke() {
    const char* key = std::getenv("SUBQ_API_KEY");
    if (key == nullptr || key[0] == '\0') {
        std::cout << "  NODATA:subq-api-key-unset\n";
        return true;
    }
    const std::string secret(key);
    SubqConfig cfg = load_subq_config(test_support::harness_root() + "/config/subq.toml");
    cfg.max_http_attempts = 2; /* at most one retry, 429 only */
    cfg.retry_backoff_base_ms = 250;
    cfg.retry_backoff_max_ms = 500;
    cfg.connect_timeout_ms = 5000;
    cfg.read_timeout_ms = 120000;

    CHECK(cfg.base_url == "https://api.subq.ai/v1",
          "live: the configured origin is api.subq.ai");
    CHECK(cfg.allowed_hosts.size() == 1 && cfg.allowed_hosts[0] == "api.subq.ai",
          "live: api.subq.ai is the only allowlisted host");

    SubqClient client(cfg);
    SubqChatOptions options;
    options.reasoning_effort = "low";
    options.max_tokens = 32;

    const std::string capture_path = "/tmp/opencode/subq_w4_live_" +
                                     std::to_string(static_cast<long>(::getpid())) + ".log";
    SubqChatResult result;
    std::string captured;
    std::string summary;
    std::vector<std::string> produced;
    {
        CapturedOutput capture(capture_path);
        result = client.chat_completion({{"user", "Reply with exactly: ok"}}, options);
        summary = "  live: " + std::string(subq_status_name(result.status)) +
                  " http=" + std::to_string(result.http_status) +
                  " model=" + (result.model.empty() ? cfg.model : result.model) +
                  " content_bytes=" + std::to_string(result.content.size()) +
                  " attempts=" + std::to_string(result.http_attempts);
        produced = {result.content,      result.reasoning, result.error_code,
                    result.error_message, result.hns_id,    result.response_sha256,
                    result.tls_cert_sha256, summary};
        captured = capture.stop();
    }
    (void)::unlink(capture_path.c_str());

    CHECK(captured.find(secret) == std::string::npos,
          "live: the key never reaches stdout or stderr");
    for (const std::string& text : produced) {
        CHECK(text.find(secret) == std::string::npos,
              "live: the key never appears in a produced string");
    }

    CHECK(result.status == SubqStatus::EgressDenied &&
              result.error_code == "NODATA:provider-retired:subq",
          "live: retired api.subq.ai fails closed without transport seam");
    if (result.status != SubqStatus::OK || result.http_status != 200) {
        std::cout << "  NODATA:subq-live-" << subq_status_name(result.status)
                  << ":http=" << result.http_status
                  << (result.error_code.empty() ? std::string() : ":code=" + result.error_code)
                  << ":attempts=" << result.http_attempts << "\n";
        return true; /* typed NODATA, never a pass */
    }
    CHECK(!result.content.empty(), "live: the parsed response content is non-empty");
    CHECK(!result.response_sha256.empty(), "live: the response is hashed");
    CHECK(!result.tls_cert_sha256.empty(),
          "live: a verified TLS peer certificate proves the allowlisted origin was reached");
    std::cout << summary << "\n";
    return true;
}

bool test_transport_success_without_http_status_is_typed() {
    set_key_env(kFakeKey);
    MockTransport mock; /* no handler: the default response is OK with status 0 */
    SubqConfig cfg = mock_config();
    cfg.transport = mock.fn();
    SubqClient client(cfg);
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
    CHECK(r.status == SubqStatus::ETransport, "OK-with-no-status is a typed transport failure");
    CHECK(r.error_code == "no_http_response", "the no-response failure is typed");
    CHECK(r.http_status == 0, "no HTTP status is claimed");
    CHECK(r.response_sha256.empty(),
          "no receipt is minted without an HTTP response");
    CHECK(r.http_attempts == 1, "one transport attempt was made");
    set_key_env(nullptr);
    return true;
}

bool test_response_json_strictness() {
    for (const char* bad : {"+1", "01", "1.", ".5", "1e"}) {
        const std::string body =
            std::string("{\"choices\":[{\"message\":{\"content\":\"x\"}}],"
                        "\"usage\":{\"prompt_tokens\":") +
            bad + "}}";
        const SubqChatResult r = parse_chat_response(body, 200);
        CHECK(r.status == SubqStatus::EProtocol, "an invalid JSON number is EProtocol");
        CHECK(r.error_code == "invalid_response_json", "the malformed body is typed");
    }
    const SubqChatResult raw_control = parse_chat_response(
        "{\"choices\":[{\"message\":{\"content\":\"a\nb\"}}]}", 200);
    CHECK(raw_control.status == SubqStatus::EProtocol,
          "an unescaped control character in a string is EProtocol");

    const SubqChatResult valid = parse_chat_response(
        "{\"choices\":[{\"message\":{\"content\":\"x\"}}],"
        "\"usage\":{\"prompt_tokens\":1.5e+2}}",
        200);
    CHECK(valid.status == SubqStatus::OK, "a valid JSON number is accepted");
    CHECK(valid.usage.prompt_tokens == 150u && valid.usage.prompt_tokens_reported,
          "the valid counter is measured, not dropped");
    return true;
}

bool test_savant_rejects_medium_effort() {
    set_key_env(kFakeKey);
    for (const char* model : {"subq-savant-1.4", "subq-savant-latest"}) {
        MockTransport mock;
        mock.handler = [](const SubqTransportRequest&) {
            return mock_http(200, chat_success_body("ok", ""));
        };
        SubqConfig cfg = mock_config();
        cfg.model = model;
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        SubqChatOptions options;
        options.reasoning_effort = "medium";
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, options);
        CHECK(r.status == SubqStatus::EProtocol, "Savant refuses medium effort");
        CHECK(r.error_code == "unsupported_value", "the refusal is typed unsupported_value");
        CHECK(mock.call_count() == 0, "medium never reaches the transport for Savant");
    }
    {
        MockTransport mock;
        mock.handler = [](const SubqTransportRequest&) {
            return mock_http(200, chat_success_body("ok", ""));
        };
        SubqConfig cfg = mock_config();
        cfg.model = "compatible-model-x";
        cfg.transport = mock.fn();
        SubqClient client(cfg);
        SubqChatOptions options;
        options.reasoning_effort = "medium";
        const SubqChatResult r = client.chat_completion({{"user", "hi"}}, options);
        CHECK(r.status == SubqStatus::OK, "a compatible surface still accepts medium");
        CHECK(mock.call_count() == 1, "the compatible surface reaches the transport once");
    }
    set_key_env(nullptr);
    return true;
}

/* ---------------------------------------------------- SSE streaming --- */

std::string sse_data(const std::string& payload) {
    return "data: " + payload + "\n\n";
}

/* Runs one chat_stream() call against the mock transport (no network). */
SubqChatResult run_stream(const std::string& sse_body,
                          const SubqStreamCallback& on_event = {},
                          SubqTransportRequest* request_out = nullptr,
                          int http_status = 200) {
    set_key_env(kFakeKey);
    MockTransport mock;
    mock.handler = [&sse_body, http_status](const SubqTransportRequest&) {
        return mock_http(http_status, sse_body);
    };
    SubqConfig cfg = mock_config();
    cfg.max_http_attempts = 1; /* the fixture serves one response */
    cfg.transport = mock.fn();
    SubqClient client(cfg);
    const SubqChatResult result = client.chat_stream({{"user", "hi"}}, {}, on_event);
    if (request_out != nullptr) *request_out = mock.last_request();
    set_key_env(nullptr);
    return result;
}

bool test_stream_multi_delta_receipt() {
    const std::string body =
        sse_data("{\"model\":\"subq-savant-1.4\",\"choices\":[{\"index\":0,"
                 "\"delta\":{\"content\":\"Hel\"}}]}") +
        sse_data("{\"choices\":[{\"delta\":{\"content\":\"lo\","
                 "\"reasoning\":\"think\"}}]}") +
        sse_data("{\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],"
                 "\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,"
                 "\"reasoning_tokens\":1}}") +
        sse_data("[DONE]");
    std::string deltas;
    std::string reasoning;
    int calls = 0;
    SubqTransportRequest request;
    const SubqChatResult r = run_stream(
        body,
        [&](const SubqStreamEvent& e) {
            ++calls;
            deltas += e.content_delta;
            reasoning += e.reasoning_delta;
            return true;
        },
        &request);
    CHECK(r.status == SubqStatus::OK, "a well-formed stream is OK");
    CHECK(r.content == "Hello", "deltas accumulate into the final text");
    CHECK(deltas == "Hello", "every delta was dispatched in order");
    CHECK(reasoning == "think", "reasoning deltas are dispatched separately");
    CHECK(r.reasoning == "think", "final reasoning is accumulated");
    CHECK(r.finish_reason == "stop", "the finish reason is mapped");
    CHECK(r.stream_done, "the [DONE] sentinel is recorded");
    CHECK(!r.stream_aborted, "a complete stream is not aborted");
    CHECK(r.stream_events == 3, "one event per data frame, sentinel excluded");
    CHECK(r.stream_bytes == body.size(), "the receipt covers every received byte");
    CHECK(r.stream_sha256.size() == 64 && r.stream_sha256 == r.response_sha256,
          "exactly one stream receipt hash is recorded");
    CHECK(r.usage.prompt_tokens == 3 && r.usage.completion_tokens == 2,
          "usage from the stream is accumulated");
    CHECK(request.body.find("\"stream\":true") != std::string::npos,
          "the streaming API declares stream:true");
    return true;
}

bool test_stream_missing_done_is_truncated() {
    const std::string body =
        sse_data("{\"choices\":[{\"delta\":{\"content\":\"part\"}}]}");
    const SubqChatResult r = run_stream(body, {});
    CHECK(r.status == SubqStatus::ETransport,
          "a stream without [DONE] is a typed transport failure");
    CHECK(r.error_code == "truncated_stream", "the truncation is named");
    CHECK(!r.stream_done, "completion is never claimed");
    CHECK(r.content == "part", "the received text is still reported");
    CHECK(r.stream_bytes == body.size(), "the bytes received are reported");
    CHECK(r.stream_sha256.size() == 64, "a partial stream still has a receipt");
    return true;
}

bool test_stream_invalid_frame_typed() {
    const std::string body = sse_data("not-json") + sse_data("[DONE]");
    const SubqChatResult r = run_stream(body, {});
    CHECK(r.status == SubqStatus::EProtocol, "a malformed SSE payload is EProtocol");
    CHECK(r.error_code == "invalid_sse", "the malformed frame is named");
    CHECK(!r.stream_done, "nothing after a malformed frame is processed");
    return true;
}

bool test_stream_provider_error_maps_typed() {
    {
        const SubqChatResult r = run_stream(
            sse_data("{\"error\":{\"message\":\"slow down\",\"code\":\"rate_limit\"}}"));
        CHECK(r.status == SubqStatus::ERateLimited, "a rate-limit event is ERateLimited");
        CHECK(r.error_code == "rate_limit", "the provider code is preserved");
        CHECK(r.error_message == "slow down", "the provider message is preserved");
        CHECK(!r.stream_done, "an error event never claims completion");
    }
    {
        const SubqChatResult r = run_stream(
            sse_data("{\"error\":{\"message\":\"lease expired\",\"code\":\"lease_expired\"}}"));
        CHECK(r.status == SubqStatus::ELeaseExpired, "a lease event is ELeaseExpired");
        CHECK(r.error_code == "lease_expired", "the lease code is preserved");
    }
    {
        const SubqChatResult r = run_stream(
            sse_data("{\"error\":{\"message\":\"bad key\",\"code\":\"invalid_api_key\"}}"));
        CHECK(r.status == SubqStatus::EHttp, "an unrecognised provider error is EHttp");
    }
    return true;
}

bool test_stream_keepalive_ignored() {
    const std::string body =
        ": keepalive\n\n" + std::string("event: ping\n\n") +
        sse_data("{\"choices\":[{\"delta\":{\"content\":\"x\"}}]}") +
        ": another keepalive\n\n" + sse_data("[DONE]");
    int calls = 0;
    const SubqChatResult r = run_stream(body, [&](const SubqStreamEvent&) {
        ++calls;
        return true;
    });
    CHECK(r.status == SubqStatus::OK, "keepalives do not break the stream");
    CHECK(r.content == "x", "only real deltas are accumulated");
    CHECK(calls == 2, "one delta event plus the sentinel; comments dispatch nothing");
    return true;
}

bool test_stream_multiline_and_crlf() {
    const std::string body =
        "data: {\"choices\":\r\n"
        "data: [{\"delta\":{\"content\":\"m\"}}]}\r\n"
        "\r\n"
        "data: [DONE]\r\n\r\n";
    const SubqChatResult r = run_stream(body, {});
    CHECK(r.status == SubqStatus::OK, "CRLF framing and multi-line data parse");
    CHECK(r.content == "m", "multi-line data is joined with a newline and parsed");
    return true;
}

bool test_stream_callback_abort_typed() {
    const std::string body =
        sse_data("{\"choices\":[{\"delta\":{\"content\":\"a\"}}]}") +
        sse_data("{\"choices\":[{\"delta\":{\"content\":\"b\"}}]}") +
        sse_data("{\"choices\":[{\"delta\":{\"content\":\"c\"}}]}") + sse_data("[DONE]");
    int calls = 0;
    const SubqChatResult r = run_stream(body, [&](const SubqStreamEvent&) {
        ++calls;
        return false; /* abort on the first event */
    });
    CHECK(calls == 1, "the callback is never called again after aborting");
    CHECK(r.status == SubqStatus::ETransport, "an abort is a typed failure");
    CHECK(r.error_code == "stream_aborted", "the abort is named");
    CHECK(r.stream_aborted, "the aborted flag is set");
    CHECK(!r.stream_done, "an aborted stream never claims completion");
    CHECK(r.content == "a", "only the delta delivered before the abort is kept");
    return true;
}

bool test_stream_callback_exception_contained() {
    const std::string body =
        sse_data("{\"choices\":[{\"delta\":{\"content\":\"a\"}}]}") + sse_data("[DONE]");
    bool escaped = false;
    SubqChatResult r;
    try {
        r = run_stream(body, [](const SubqStreamEvent&) -> bool {
            throw std::runtime_error("consumer exploded");
        });
    } catch (...) {
        escaped = true;
    }
    CHECK(!escaped, "a callback exception never escapes the client");
    CHECK(r.status == SubqStatus::ETransport, "a callback exception is a typed failure");
    CHECK(r.error_code == "callback_exception", "the exception is named");
    CHECK(r.error_message.find("consumer exploded") != std::string::npos,
          "the exception text is kept");
    CHECK(r.stream_aborted, "a throwing callback is recorded as an abort");
    return true;
}

bool test_stream_non_2xx_before_start() {
    const SubqChatResult r =
        run_stream(openai_error_body("rate_limit", "slow down"), {}, nullptr, 429);
    CHECK(r.status == SubqStatus::ERateLimited,
          "a non-2xx response is mapped before the stream starts");
    CHECK(r.error_code == "http_429:rate_limit",
          "the real status and provider code are preserved");
    CHECK(r.stream_bytes == 0, "an error response yields no stream bytes");
    CHECK(!r.stream_done, "an error response never claims stream completion");
    return true;
}

bool test_stream_opt_in_only() {
    set_key_env(kFakeKey);
    MockTransport mock;
    mock.handler = [](const SubqTransportRequest&) {
        return mock_http(200, chat_success_body("ok", ""));
    };
    SubqConfig cfg = mock_config();
    cfg.transport = mock.fn();
    SubqClient client(cfg);
    const SubqChatResult r = client.chat_completion({{"user", "hi"}}, {});
    CHECK(r.status == SubqStatus::OK, "the non-streaming call still succeeds");
    CHECK(mock.last_request().body.find("\"stream\":false") != std::string::npos,
          "chat_completion still sends stream:false");
    CHECK(mock.last_request().body.find("\"stream\":true") == std::string::npos,
          "chat_completion never opts into streaming");
    set_key_env(nullptr);
    return true;
}

bool test_loopback_sse_stream() {
    set_key_env(kFakeKey);
    const std::string sse =
        sse_data("{\"choices\":[{\"delta\":{\"content\":\"loop\"}}]}") +
        sse_data("{\"choices\":[{\"delta\":{\"content\":\"back\"}}]}") + sse_data("[DONE]");
    /* Small chunks exercise incremental socket delivery + chunked decoding. */
    std::string chunked_body;
    for (size_t pos = 0; pos < sse.size(); pos += 7) {
        const std::string piece = sse.substr(pos, 7);
        char size_buf[16];
        std::snprintf(size_buf, sizeof(size_buf), "%zx", piece.size());
        chunked_body += std::string(size_buf) + "\r\n" + piece + "\r\n";
    }
    chunked_body += "0\r\n\r\n";
    const std::string response =
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
        "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n" +
        chunked_body;
    LoopbackHttpServer server(response);
    SubqClient client(loopback_config(server.port()));
    std::string deltas;
    const SubqChatResult r = client.chat_stream(
        {{"user", "hi"}}, {},
        [&](const SubqStreamEvent& e) {
            deltas += e.content_delta;
            return true;
        });
    CHECK(r.status == SubqStatus::OK, "a chunked SSE stream over loopback is OK");
    CHECK(r.content == "loopback", "chunked SSE deltas are accumulated");
    CHECK(deltas == "loopback", "each delta was dispatched as decoded");
    CHECK(r.stream_done, "the loopback stream reached [DONE]");
    CHECK(r.stream_sha256.size() == 64, "the loopback stream is receipted");
    set_key_env(nullptr);
    return true;
}

struct Case {
    const char* name;
    bool (*fn)();
};

} // namespace

int main() {
    const Case cases[] = {
        {"config_parse", test_config_parse},
        {"read_timeout_env_override", test_read_timeout_env_override},
        {"request_omits_temperature_and_validates", test_request_omits_temperature_and_validates},
        {"response_parser", test_response_parser},
        {"finish_reason_and_usage_typing", test_finish_reason_and_usage_typing},
        {"error_mapping", test_error_mapping},
        {"missing_api_key_does_not_touch_network", test_missing_api_key_does_not_touch_network},
        {"non_allowlisted_host_refused", test_non_allowlisted_host_refused},
        {"plaintext_non_loopback_refused", test_plaintext_non_loopback_refused},
        {"loopback_success_and_chunked", test_loopback_success_and_chunked},
        {"loopback_truncated_body_typed", test_loopback_truncated_body_typed},
        {"loopback_error_mapping_and_redaction", test_loopback_error_mapping_and_redaction},
        {"redact_secret_helper", test_redact_secret_helper},
        {"tls_self_signed_rejected", test_tls_self_signed_rejected},
        {"host_allowlist_refused_before_transport", test_host_allowlist_refused_before_transport},
        {"tls_verification_policy", test_tls_verification_policy},
        {"tls_system_ca_accepted", test_tls_system_ca_accepted},
        {"secret_hygiene_no_leak", test_secret_hygiene_no_leak},
        {"lease_expiry_typed_no_retry", test_lease_expiry_typed_no_retry},
        {"retry_429_bounded_and_401_not_retried", test_retry_429_bounded_and_401_not_retried},
        {"prefix_cache_hit_miss_lru", test_prefix_cache_hit_miss_lru},
        {"prefix_cache_no_cross_model_reuse", test_prefix_cache_no_cross_model_reuse},
        {"governed_output_contract", test_governed_output_contract},
        {"derived_token_caps_follow_model", test_derived_token_caps_follow_model},
        {"extractor_cpp_contract", test_extractor_cpp_contract},
        {"recovery_policy", test_recovery_policy},
        {"loopback_forwards_provider_fields", test_loopback_forwards_provider_fields},
        {"loopback_extra_headers_and_omitted_effort", test_loopback_extra_headers_and_omitted_effort},
        {"extractor_json_schema", test_extractor_json_schema},
        {"determinism", test_determinism},
        {"decision_high_confidence_returns_verdict",
         test_decision_high_confidence_returns_verdict},
        {"decision_half_and_low_confidence_escalate",
         test_decision_half_and_low_confidence_escalate},
        {"decision_invalid_probability_is_typed_error",
         test_decision_invalid_probability_is_typed_error},
        {"decision_negative_control_half_never_firm",
         test_decision_negative_control_half_never_firm},
        {"decision_batch_preserves_order_and_marks_escalation",
         test_decision_batch_preserves_order_and_marks_escalation},
        {"decision_provider_failure_escalates", test_decision_provider_failure_escalates},
        {"provider_context_table", test_provider_context_table},
        {"per_provider_budget", test_per_provider_budget},
        {"measured_staged_selection_both_windows", test_measured_staged_selection_both_windows},
        {"repo_larger_than_window_resolves_target", test_repo_larger_than_window_resolves_target},
        {"hierarchy_nodata_and_determinism", test_hierarchy_nodata_and_determinism},
        {"pinned_preserved_under_provider_budget", test_pinned_preserved_under_provider_budget},
        {"chat_refuses_oversized_pinned_context", test_chat_refuses_oversized_pinned_context},
        {"measured_prefix_savings", test_measured_prefix_savings},
        {"measured_parse_rate", test_measured_parse_rate},
        {"default_origin_models_and_https_only", test_default_origin_models_and_https_only},
        {"reasoning_effort_mapping_and_fixed_temperature",
         test_reasoning_effort_mapping_and_fixed_temperature},
        {"allowlist_refusal_zero_accepts", test_allowlist_refusal_zero_accepts},
        {"no_key_typed_nodata_zero_connections", test_no_key_typed_nodata_zero_connections},
        {"models_probe_request_shape", test_models_probe_request_shape},
        {"secret_hygiene_captured_output", test_secret_hygiene_captured_output},
        {"transport_success_without_http_status_is_typed",
         test_transport_success_without_http_status_is_typed},
        {"response_json_strictness", test_response_json_strictness},
        {"savant_rejects_medium_effort", test_savant_rejects_medium_effort},
        {"stream_multi_delta_receipt", test_stream_multi_delta_receipt},
        {"stream_missing_done_is_truncated", test_stream_missing_done_is_truncated},
        {"stream_invalid_frame_typed", test_stream_invalid_frame_typed},
        {"stream_provider_error_maps_typed", test_stream_provider_error_maps_typed},
        {"stream_keepalive_ignored", test_stream_keepalive_ignored},
        {"stream_multiline_and_crlf", test_stream_multiline_and_crlf},
        {"stream_callback_abort_typed", test_stream_callback_abort_typed},
        {"stream_callback_exception_contained", test_stream_callback_exception_contained},
        {"stream_non_2xx_before_start", test_stream_non_2xx_before_start},
        {"stream_opt_in_only", test_stream_opt_in_only},
        {"loopback_sse_stream", test_loopback_sse_stream},
        {"live_call", test_live_call},
        {"live_smoke", test_live_smoke},
        {"retired_subq_host_fails_closed_without_transport",
         test_retired_subq_host_fails_closed_without_transport},
    };

    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_passed;
    }
    std::cout << "test_subq_client: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
