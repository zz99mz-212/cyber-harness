#include "cyber/subq_client.hpp"

#include "cyber/core.hpp"
#include "cyber/fog_context.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <ctime>
#include <exception>
#include <fstream>
#include <limits>
#include <memory>
#include <sstream>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace cyber::fleet {

const char* subq_status_name(SubqStatus status) noexcept {
    switch (status) {
        case SubqStatus::OK:          return "OK";
        case SubqStatus::NoApiKey:    return "NoApiKey";
        case SubqStatus::EgressDenied:return "EgressDenied";
        case SubqStatus::ETls:        return "ETls";
        case SubqStatus::ETransport:  return "ETransport";
        case SubqStatus::EHttp:       return "EHttp";
        case SubqStatus::EProtocol:   return "EProtocol";
        case SubqStatus::EBudget:     return "EBudget";
        case SubqStatus::ERateLimited:return "ERateLimited";
        case SubqStatus::EContext:   return "EContext";
        case SubqStatus::ELeaseExpired: return "ELeaseExpired";
    }
    return "EProtocol";
}

const char* subq_finish_reason_name(SubqFinishReason reason) noexcept {
    switch (reason) {
        case SubqFinishReason::NotReported:  return "NotReported";
        case SubqFinishReason::Stop:         return "Stop";
        case SubqFinishReason::Length:       return "Length";
        case SubqFinishReason::ContentFilter:return "ContentFilter";
        case SubqFinishReason::ToolCalls:    return "ToolCalls";
        case SubqFinishReason::FunctionCall: return "FunctionCall";
        case SubqFinishReason::Unknown:      return "Unknown";
    }
    return "Unknown";
}

namespace {

constexpr size_t kMaxBodyBytes = 16u * 1024u * 1024u;

/* ------------------------------------------------------------- text --- */

std::string to_lower_ascii(std::string_view s) {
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

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

/* ------------------------------------------------------------- JSON --- */

struct Json {
    enum class Type { Null, Bool, Number, String, Array, Object } type = Type::Null;
    bool                                        boolean = false;
    double                                      number = 0;
    std::string                                 str;
    std::vector<Json>                           arr;
    std::vector<std::pair<std::string, Json>>    obj;

    const Json* find(std::string_view key) const {
        if (type != Type::Object) return nullptr;
        for (const auto& kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
};

void append_utf8(std::string& out, unsigned cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

class JsonParser {
public:
    explicit JsonParser(std::string_view text) : s_(text) {}

    bool parse(Json& out) {
        skip_ws();
        if (!parse_value(out, 0)) return false;
        skip_ws();
        return pos_ == s_.size();
    }

private:
    void skip_ws() {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\n' || s_[pos_] == '\r')) {
            ++pos_;
        }
    }

    bool parse_value(Json& out, int depth) {
        if (depth > 128 || pos_ >= s_.size()) return false;
        const char c = s_[pos_];
        switch (c) {
            case '{': return parse_object(out, depth);
            case '[': return parse_array(out, depth);
            case '"': {
                out.type = Json::Type::String;
                return parse_string(out.str);
            }
            case 't':
                if (s_.substr(pos_, 4) == "true") {
                    out.type = Json::Type::Bool;
                    out.boolean = true;
                    pos_ += 4;
                    return true;
                }
                return false;
            case 'f':
                if (s_.substr(pos_, 5) == "false") {
                    out.type = Json::Type::Bool;
                    out.boolean = false;
                    pos_ += 5;
                    return true;
                }
                return false;
            case 'n':
                if (s_.substr(pos_, 4) == "null") {
                    out.type = Json::Type::Null;
                    pos_ += 4;
                    return true;
                }
                return false;
            default: return parse_number(out);
        }
    }

    bool parse_object(Json& out, int depth) {
        out.type = Json::Type::Object;
        ++pos_; // {
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
        for (;;) {
            skip_ws();
            std::string key;
            if (pos_ >= s_.size() || s_[pos_] != '"' || !parse_string(key)) return false;
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            skip_ws();
            Json value;
            if (!parse_value(value, depth + 1)) return false;
            out.obj.emplace_back(std::move(key), std::move(value));
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == ',') { ++pos_; continue; }
            if (s_[pos_] == '}') { ++pos_; return true; }
            return false;
        }
    }

    bool parse_array(Json& out, int depth) {
        out.type = Json::Type::Array;
        ++pos_; // [
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
        for (;;) {
            skip_ws();
            Json value;
            if (!parse_value(value, depth + 1)) return false;
            out.arr.push_back(std::move(value));
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == ',') { ++pos_; continue; }
            if (s_[pos_] == ']') { ++pos_; return true; }
            return false;
        }
    }

    bool parse_hex4(unsigned& value) {
        if (pos_ + 4 > s_.size()) return false;
        value = 0;
        for (int i = 0; i < 4; ++i) {
            const char h = s_[pos_++];
            value <<= 4;
            if (h >= '0' && h <= '9') value |= static_cast<unsigned>(h - '0');
            else if (h >= 'a' && h <= 'f') value |= static_cast<unsigned>(h - 'a' + 10);
            else if (h >= 'A' && h <= 'F') value |= static_cast<unsigned>(h - 'A' + 10);
            else return false;
        }
        return true;
    }

    bool parse_string(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') return true;
            if (c != '\\') {
                /* RFC 8259: an unescaped control character is not valid JSON.
                 * Accepting it would turn a malformed provider body into a
                 * measured value. */
                if (static_cast<unsigned char>(c) < 0x20) return false;
                out.push_back(c);
                continue;
            }
            if (pos_ >= s_.size()) return false;
            const char esc = s_[pos_++];
            switch (esc) {
                case '"':  out.push_back('"');  break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/');  break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    unsigned cp = 0;
                    if (!parse_hex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 1 < s_.size() &&
                        s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                        pos_ += 2;
                        unsigned low = 0;
                        if (!parse_hex4(low)) return false;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    }
                    append_utf8(out, cp);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    bool consume_digits() {
        const size_t start = pos_;
        while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        return pos_ > start;
    }

    /* RFC 8259 number grammar: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
     * A lenient strtod-only scan accepted "+1", "01", "1." and ".5", turning
     * malformed JSON into a measured usage counter. */
    bool parse_number(Json& out) {
        const size_t start = pos_;
        if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size()) return false;
        if (s_[pos_] == '0') {
            ++pos_;
        } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
            (void)consume_digits();
        } else {
            return false;
        }
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            if (!consume_digits()) return false;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (!consume_digits()) return false;
        }
        const std::string token(s_.substr(start, pos_ - start));
        char* end = nullptr;
        const double value = std::strtod(token.c_str(), &end);
        if (end == token.c_str() || (end != nullptr && *end != '\0')) return false;
        out.type = Json::Type::Number;
        out.number = value;
        return true;
    }

    std::string_view s_;
    size_t           pos_ = 0;
};

std::string json_string(const Json& root, std::string_view key, std::string fallback = {}) {
    const Json* value = root.find(key);
    if (value != nullptr && value->type == Json::Type::String) return value->str;
    return fallback;
}

/* Presence-aware counter read: returns true only when the key exists as a
 * non-negative JSON number. An absent key leaves `out` untouched, which is how
 * a caller can tell "not reported" from a measured 0. */
bool json_u32_present(const Json& root, std::string_view key, uint32_t& out) {
    const Json* value = root.find(key);
    if (value == nullptr || value->type != Json::Type::Number) return false;
    if (!(value->number >= 0.0)) return false;
    const double bounded = value->number > 4294967295.0 ? 4294967295.0 : value->number;
    out = static_cast<uint32_t>(bounded);
    return true;
}

SubqStatus status_for_http(int http_status) {
    if (http_status == 429) return SubqStatus::ERateLimited;
    if (http_status == 402) return SubqStatus::EBudget;
    if (http_status >= 400) return SubqStatus::EHttp;
    return SubqStatus::OK;
}

/* --------------------------------------------------------------- URL --- */

struct ParsedUrl {
    bool        valid = false;
    std::string scheme;
    std::string host;
    uint16_t    port = 0;
    std::string path = "/";
};

ParsedUrl parse_url(std::string_view url) {
    ParsedUrl out;
    std::string_view rest = url;
    const size_t scheme_pos = rest.find("://");
    if (scheme_pos != std::string_view::npos) {
        out.scheme = to_lower_ascii(rest.substr(0, scheme_pos));
        rest = rest.substr(scheme_pos + 3);
    } else {
        out.scheme = "https";
    }
    if (out.scheme != "http" && out.scheme != "https") return out;

    const size_t slash = rest.find('/');
    const std::string_view authority = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    out.path = (slash == std::string_view::npos) ? "/" : std::string(rest.substr(slash));
    if (authority.empty()) return out;

    std::string_view host_port = authority;
    if (authority.front() == '[') {
        const size_t close = authority.find(']');
        if (close == std::string_view::npos) return out;
        out.host = std::string(authority.substr(1, close - 1));
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') return out;
            host_port = authority.substr(close + 2);
        } else {
            host_port = {};
        }
    } else {
        const size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos && authority.find(':') == colon) {
            out.host = std::string(authority.substr(0, colon));
            host_port = authority.substr(colon + 1);
        } else {
            out.host = std::string(authority);
            host_port = {};
        }
    }
    if (out.host.empty()) return out;
    if (!host_port.empty()) {
        try {
            const unsigned long p = std::stoul(std::string(host_port));
            if (p == 0 || p > 65535) return out;
            out.port = static_cast<uint16_t>(p);
        } catch (...) {
            return out;
        }
    } else {
        out.port = (out.scheme == "https") ? 443 : 80;
    }
    out.valid = true;
    return out;
}

std::string join_path(std::string base, std::string_view endpoint) {
    while (!base.empty() && base.back() == '/') base.pop_back();
    if (endpoint.empty()) return base.empty() ? "/" : base;
    if (endpoint.front() != '/') base.push_back('/');
    base.append(endpoint);
    return base.empty() ? "/" : base;
}

bool is_loopback_host(std::string_view host) {
    const std::string h = to_lower_ascii(host);
    if (h == "localhost" || h == "::1" || h == "0:0:0:0:0:0:0:1") return true;
    if (h.rfind("127.", 0) == 0) return true;
    return false;
}

/* SubQ retired 2026-12-21 (no longer free): block real network calls to api.subq.ai. */
bool is_retired_subq_host(std::string_view host) {
    const std::string h = to_lower_ascii(host);
    return h == "api.subq.ai" ||
           (h.size() > 12 && h.compare(h.size() - 12, 12, ".api.subq.ai") == 0);
}

bool host_allowed(const SubqConfig& cfg, std::string_view host) {
    for (const auto& allowed : cfg.allowed_hosts) {
        if (to_lower_ascii(allowed) == to_lower_ascii(host)) return true;
    }
    return false;
}

/* Egress is decided before any DNS lookup or socket creation. */
SubqStatus check_egress(const SubqConfig& cfg, const ParsedUrl& url,
                        std::string& error_code, std::string& error_message) {
    if (!url.valid) {
        if (url.scheme != "http" && url.scheme != "https") {
            error_code = "unsupported_scheme";
            error_message = "base_url scheme '" + url.scheme + "' is not http(s)";
            return SubqStatus::EgressDenied;
        }
        error_code = "invalid_base_url";
        error_message = "base_url is not a valid http(s) URL";
        return SubqStatus::ETransport;
    }
    if (!cfg.allow_network) {
        error_code = "network-disabled";
        error_message = "network access is disabled by configuration";
        return SubqStatus::EgressDenied;
    }
    if (!host_allowed(cfg, url.host)) {
        error_code = "host-not-allowlisted";
        error_message = "host " + url.host + " is not in allowed_hosts";
        return SubqStatus::EgressDenied;
    }
    if (url.scheme == "http" && !is_loopback_host(url.host)) {
        error_code = "plaintext-non-loopback";
        error_message = "refusing plaintext HTTP to non-loopback host " + url.host;
        return SubqStatus::EgressDenied;
    }
    return SubqStatus::OK;
}

std::string api_key_from_env(const SubqConfig& cfg) {
    if (cfg.api_key_env.empty()) return {};
    const char* value = std::getenv(cfg.api_key_env.c_str());
    return (value != nullptr) ? std::string(value) : std::string();
}

/* ------------------------------------------------------------ socket --- */

bool wait_fd(int fd, short events, uint32_t timeout_ms) {
    pollfd p{};
    p.fd = fd;
    p.events = events;
    for (;;) {
        const int rc = ::poll(&p, 1, static_cast<int>(timeout_ms));
        if (rc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (rc == 0) return false;
        return (p.revents & (events | POLLHUP | POLLERR)) != 0;
    }
}

int connect_tcp(const std::string& host, uint16_t port, uint32_t timeout_ms,
                std::string& error_message) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* result = nullptr;
    const std::string port_str = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &result) != 0) {
        error_message = "dns resolution failed for " + host;
        return -1;
    }
    int fd = -1;
    for (addrinfo* ai = result; ai != nullptr; ai = ai->ai_next) {
        fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        const int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        bool connected = false;
        if (::connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            connected = true;
        } else if (errno == EINPROGRESS && wait_fd(fd, POLLOUT, timeout_ms)) {
            int so_error = 0;
            socklen_t len = sizeof(so_error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &len) == 0 && so_error == 0) {
                connected = true;
            }
        }
        if (connected) break;
        ::close(fd);
        fd = -1;
    }
    freeaddrinfo(result);
    if (fd < 0) error_message = "tcp connect failed to " + host;
    return fd;
}

enum class IoResult { Ok, Closed, Timeout, Error };

/* Receives decoded response-body bytes as they arrive. Returning false
 * aborts the read; the caller keeps exactly what was already delivered. */
using BodySink = std::function<bool(std::string_view)>;

struct Conn {
    int  fd = -1;
    SSL* ssl = nullptr;
};

IoResult conn_send(Conn& conn, std::string_view data, uint32_t timeout_ms,
                   std::string& error_message) {
    size_t sent = 0;
    while (sent < data.size()) {
        if (conn.ssl != nullptr) {
            const int rc = SSL_write(conn.ssl, data.data() + sent,
                                     static_cast<int>(data.size() - sent));
            if (rc > 0) {
                sent += static_cast<size_t>(rc);
                continue;
            }
            const int err = SSL_get_error(conn.ssl, rc);
            if (err == SSL_ERROR_WANT_READ) {
                if (!wait_fd(conn.fd, POLLIN, timeout_ms)) {
                    error_message = "tls write timeout";
                    return IoResult::Timeout;
                }
                continue;
            }
            if (err == SSL_ERROR_WANT_WRITE) {
                if (!wait_fd(conn.fd, POLLOUT, timeout_ms)) {
                    error_message = "tls write timeout";
                    return IoResult::Timeout;
                }
                continue;
            }
            error_message = "tls write error";
            return IoResult::Error;
        }
        const ssize_t rc = ::send(conn.fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (rc > 0) {
            sent += static_cast<size_t>(rc);
            continue;
        }
        if (rc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!wait_fd(conn.fd, POLLOUT, timeout_ms)) {
                error_message = "write timeout";
                return IoResult::Timeout;
            }
            continue;
        }
        if (rc < 0 && errno == EINTR) continue;
        error_message = "socket write failed";
        return IoResult::Error;
    }
    return IoResult::Ok;
}

IoResult conn_recv(Conn& conn, char* buffer, size_t capacity, uint32_t timeout_ms,
                   size_t& received, std::string& error_message) {
    received = 0;
    for (;;) {
        if (conn.ssl != nullptr) {
            const int rc = SSL_read(conn.ssl, buffer, static_cast<int>(capacity));
            if (rc > 0) {
                received = static_cast<size_t>(rc);
                return IoResult::Ok;
            }
            const int err = SSL_get_error(conn.ssl, rc);
            if (err == SSL_ERROR_WANT_READ) {
                if (!wait_fd(conn.fd, POLLIN, timeout_ms)) {
                    error_message = "tls read timeout";
                    return IoResult::Timeout;
                }
                continue;
            }
            if (err == SSL_ERROR_WANT_WRITE) {
                if (!wait_fd(conn.fd, POLLOUT, timeout_ms)) {
                    error_message = "tls read timeout";
                    return IoResult::Timeout;
                }
                continue;
            }
            if (err == SSL_ERROR_ZERO_RETURN) return IoResult::Closed;
            error_message = "tls read error";
            return IoResult::Error;
        }
        if (!wait_fd(conn.fd, POLLIN, timeout_ms)) {
            error_message = "read timeout";
            return IoResult::Timeout;
        }
        const ssize_t rc = ::recv(conn.fd, buffer, capacity, 0);
        if (rc > 0) {
            received = static_cast<size_t>(rc);
            return IoResult::Ok;
        }
        if (rc == 0) return IoResult::Closed;
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        error_message = "socket read failed";
        return IoResult::Error;
    }
}

std::string cert_sha256(X509* cert) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int  len = 0;
    if (X509_digest(cert, EVP_sha256(), digest, &len) != 1) return {};
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(static_cast<size_t>(len) * 2);
    for (unsigned int i = 0; i < len; ++i) {
        out.push_back(kHex[(digest[i] >> 4) & 0xF]);
        out.push_back(kHex[digest[i] & 0xF]);
    }
    return out;
}

struct SslCtxDeleter {
    void operator()(SSL_CTX* ctx) const { SSL_CTX_free(ctx); }
};
struct SslDeleter {
    void operator()(SSL* ssl) const { SSL_free(ssl); }
};
struct CertDeleter {
    void operator()(X509* cert) const { X509_free(cert); }
};

bool tls_handshake(SSL* ssl, int fd, uint32_t timeout_ms, std::string& error_message) {
    for (;;) {
        const int rc = SSL_connect(ssl);
        if (rc == 1) return true;
        const int err = SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_WANT_READ) {
            if (!wait_fd(fd, POLLIN, timeout_ms)) {
                error_message = "tls handshake timeout";
                return false;
            }
            continue;
        }
        if (err == SSL_ERROR_WANT_WRITE) {
            if (!wait_fd(fd, POLLOUT, timeout_ms)) {
                error_message = "tls handshake timeout";
                return false;
            }
            continue;
        }
        const long verify = SSL_get_verify_result(ssl);
        error_message = (verify != X509_V_OK)
                            ? "tls certificate verification failed"
                            : "tls handshake failed";
        return false;
    }
}

/* ------------------------------------------------------------- HTTP --- */

struct RawHttpResponse {
    int         status = 0;
    std::string body;
};

int parse_status_line(std::string_view headers) {
    if (headers.rfind("HTTP/", 0) != 0) return 0;
    const size_t first = headers.find(' ');
    if (first == std::string_view::npos) return 0;
    const size_t second = headers.find(' ', first + 1);
    const std::string_view token =
        headers.substr(first + 1, (second == std::string_view::npos) ? std::string_view::npos
                                                                    : second - first - 1);
    try {
        return std::stoi(std::string(token));
    } catch (...) {
        return 0;
    }
}

bool decode_chunked(std::string_view raw, std::string& out, bool& complete) {
    complete = false;
    size_t pos = 0;
    while (pos < raw.size()) {
        const size_t line_end = raw.find("\r\n", pos);
        if (line_end == std::string_view::npos) return true; // need more data
        std::string size_line(raw.substr(pos, line_end - pos));
        const size_t semi = size_line.find(';');
        if (semi != std::string::npos) size_line.resize(semi);
        size_line = trim_ascii(size_line);
        unsigned long long chunk = 0;
        try {
            size_t consumed = 0;
            chunk = std::stoull(size_line, &consumed, 16);
            if (consumed != size_line.size()) return false;
        } catch (...) {
            return false;
        }
        pos = line_end + 2;
        if (chunk == 0) {
            complete = true;
            return true;
        }
        if (pos + chunk + 2 > raw.size()) return true; // need more data
        out.append(raw.substr(pos, chunk));
        pos += chunk;
        if (raw.substr(pos, 2) != "\r\n") return false;
        pos += 2;
    }
    return true;
}

struct CallOutcome {
    SubqStatus  status = SubqStatus::OK;
    int         http_status = 0;
    std::string body;
    std::string response_sha256;
    std::string tls_cert_sha256;
    std::string error_code;
    std::string error_message;
    uint32_t              attempts = 0;
    std::vector<uint32_t> retry_delays_ms;
};

struct WireRequest {
    std::string                                      method;
    std::string                                      path;
    std::vector<std::pair<std::string, std::string>>  headers;
    std::string                                      body;
};

/* One request shape shared by the socket transport and the test transport:
 * transport-owned headers are emitted first and caller headers can never
 * override them. */
WireRequest build_wire_request(const ParsedUrl& url,
                               const std::string& method,
                               const std::string& endpoint,
                               const std::string& api_key,
                               const std::string& request_body,
                               const std::map<std::string, std::string>* extra_headers) {
    WireRequest out;
    out.method = method;
    out.path = join_path(url.path, endpoint);
    out.body = request_body;

    std::string host_header = url.host;
    const bool default_port = (url.scheme == "https" && url.port == 443) ||
                              (url.scheme == "http" && url.port == 80);
    if (!default_port) host_header += ":" + std::to_string(url.port);

    out.headers.emplace_back("Host", host_header);
    out.headers.emplace_back("Accept", "application/json");
    out.headers.emplace_back("User-Agent", "cyber-harness/2.0");
    if (!api_key.empty()) {
        out.headers.emplace_back("Authorization", "Bearer " + api_key);
    }
    if (!request_body.empty() || method == "POST") {
        out.headers.emplace_back("Content-Type", "application/json");
        out.headers.emplace_back("Content-Length", std::to_string(request_body.size()));
    }
    if (extra_headers != nullptr) {
        for (const auto& [name, value] : *extra_headers) {
            if (name.empty() || value.empty()) continue;
            const std::string lower_name = to_lower_ascii(name);
            /* Transport-owned headers are never overridden by caller data. */
            if (lower_name == "host" || lower_name == "authorization" ||
                lower_name == "content-type" || lower_name == "content-length" ||
                lower_name == "connection" || lower_name == "transfer-encoding") {
                continue;
            }
            out.headers.emplace_back(name, value);
        }
    }
    out.headers.emplace_back("Connection", "close");
    return out;
}

std::string serialize_wire_request(const WireRequest& wire) {
    std::string request;
    request.reserve(wire.body.size() + 256);
    request += wire.method;
    request.push_back(' ');
    request += wire.path;
    request += " HTTP/1.1\r\n";
    for (const auto& [name, value] : wire.headers) {
        request += name;
        request += ": ";
        request += value;
        request += "\r\n";
    }
    request += "\r\n";
    request += wire.body;
    return request;
}

SubqTransportRequest transport_request_from_wire(const ParsedUrl& url,
                                                 const WireRequest& wire) {
    SubqTransportRequest out;
    out.method = wire.method;
    out.host = url.host;
    out.port = url.port;
    out.path = wire.path;
    out.body = wire.body;
    out.url = url.scheme + "://" + url.host;
    const bool default_port = (url.scheme == "https" && url.port == 443) ||
                              (url.scheme == "http" && url.port == 80);
    if (!default_port) out.url += ":" + std::to_string(url.port);
    out.url += wire.path;
    for (const auto& [name, value] : wire.headers) out.headers[name] = value;
    return out;
}

SubqStatus http_request(const SubqConfig& cfg,
                        const ParsedUrl& url,
                        const std::string& method,
                        const std::string& endpoint,
                        const std::string& api_key,
                        const std::string& request_body,
                        RawHttpResponse& out,
                        std::string* tls_cert_sha,
                        std::string& error_code,
                        std::string& error_message,
                        const std::map<std::string, std::string>* extra_headers = nullptr,
                        const BodySink* body_sink = nullptr) {
    const std::string request =
        serialize_wire_request(build_wire_request(url, method, endpoint, api_key,
                                                  request_body, extra_headers));

    int fd = connect_tcp(url.host, url.port, cfg.connect_timeout_ms, error_message);
    if (fd < 0) {
        error_code = "connect_failed";
        return SubqStatus::ETransport;
    }

    Conn conn{fd, nullptr};
    std::unique_ptr<SSL_CTX, SslCtxDeleter> ctx;
    std::unique_ptr<SSL, SslDeleter>       ssl_holder;

    if (url.scheme == "https") {
        ctx.reset(SSL_CTX_new(TLS_client_method()));
        if (!ctx) {
            ::close(fd);
            error_code = "tls_context_failed";
            error_message = "could not create TLS context";
            return SubqStatus::ETls;
        }
        const SubqTlsPolicy tls = subq_tls_policy();
        /* Fail closed: the mode is the peer-verification mode regardless of
         * any policy field. verify_none is asserted false by the tests and is
         * never consulted here. */
        SSL_CTX_set_verify(ctx.get(), subq_tls_verify_mode(), nullptr);
        if (tls.system_trust_store) {
            (void)SSL_CTX_set_default_verify_paths(ctx.get());
        }
        ssl_holder.reset(SSL_new(ctx.get()));
        if (!ssl_holder) {
            ::close(fd);
            error_code = "tls_context_failed";
            error_message = "could not create TLS session";
            return SubqStatus::ETls;
        }
        if (tls.hostname_check) {
            (void)SSL_set_tlsext_host_name(ssl_holder.get(), url.host.c_str());
            (void)SSL_set1_host(ssl_holder.get(), url.host.c_str());
        }
        (void)SSL_set_fd(ssl_holder.get(), fd);
        SSL_set_connect_state(ssl_holder.get());
        if (!tls_handshake(ssl_holder.get(), fd, cfg.read_timeout_ms, error_message)) {
            ::close(fd);
            error_code = "tls_handshake_failed";
            return SubqStatus::ETls;
        }
        std::unique_ptr<X509, CertDeleter> cert(SSL_get1_peer_certificate(ssl_holder.get()));
        if (cert) {
            if (tls_cert_sha != nullptr) *tls_cert_sha = cert_sha256(cert.get());
        }
        conn.ssl = ssl_holder.get();
    }

    IoResult io = conn_send(conn, request, cfg.read_timeout_ms, error_message);
    if (io != IoResult::Ok) {
        ::close(fd);
        error_code = (io == IoResult::Timeout) ? "write_timeout" : "write_failed";
        return SubqStatus::ETransport;
    }

    std::string raw;
    raw.reserve(8192);
    size_t header_end = std::string::npos;
    size_t content_length = std::string::npos;
    bool   chunked = false;
    size_t body_emitted = 0; /* decoded body bytes already delivered to the sink */
    int    early_status = 0; /* status parsed as soon as the headers are complete */

    for (;;) {
        if (raw.size() > kMaxBodyBytes) {
            ::close(fd);
            error_code = "response_too_large";
            error_message = "response exceeded the 16 MiB bound";
            return SubqStatus::EProtocol;
        }
        char buffer[16384];
        size_t received = 0;
        io = conn_recv(conn, buffer, sizeof(buffer), cfg.read_timeout_ms, received, error_message);
        if (io == IoResult::Closed) break;
        if (io == IoResult::Timeout) {
            ::close(fd);
            error_code = "read_timeout";
            return SubqStatus::ETransport;
        }
        if (io == IoResult::Error) {
            ::close(fd);
            error_code = "read_failed";
            return SubqStatus::ETransport;
        }
        raw.append(buffer, received);

        if (header_end == std::string::npos) {
            header_end = raw.find("\r\n\r\n");
            if (header_end != std::string::npos) {
                const std::string header_block = raw.substr(0, header_end);
                early_status = parse_status_line(header_block);
                size_t line_start = header_block.find("\r\n");
                while (line_start != std::string::npos) {
                    const size_t next = header_block.find("\r\n", line_start + 2);
                    const std::string line = header_block.substr(
                        line_start + 2,
                        (next == std::string::npos ? header_block.size() : next) - line_start - 2);
                    const size_t colon = line.find(':');
                    if (colon != std::string::npos) {
                        const std::string key = to_lower_ascii(trim_ascii(line.substr(0, colon)));
                        const std::string value = trim_ascii(line.substr(colon + 1));
                        if (key == "content-length") {
                            try {
                                content_length = static_cast<size_t>(std::stoull(value));
                            } catch (...) {
                                content_length = std::string::npos;
                            }
                        } else if (key == "transfer-encoding" &&
                                   to_lower_ascii(value).find("chunked") != std::string::npos) {
                            chunked = true;
                        }
                    }
                    line_start = next;
                }
                if (content_length != std::string::npos && content_length > kMaxBodyBytes) {
                    ::close(fd);
                    error_code = "response_too_large";
                    error_message = "declared Content-Length exceeds the 16 MiB bound";
                    return SubqStatus::EProtocol;
                }
            }
        }

        if (header_end != std::string::npos) {
            const std::string_view body_raw(raw.data() + header_end + 4,
                                            raw.size() - header_end - 4);
            const bool deliver = body_sink != nullptr && early_status >= 200 &&
                                 early_status < 300;
            auto feed = [&](std::string_view bytes) -> bool {
                if (!deliver || bytes.empty()) return true;
                if (!(*body_sink)(bytes)) {
                    ::close(fd);
                    error_code = "stream_aborted";
                    error_message = "stream consumer aborted the read";
                    return false;
                }
                return true;
            };
            if (chunked) {
                std::string decoded;
                bool complete = false;
                const bool decode_ok = decode_chunked(body_raw, decoded, complete);
                /* Deliver complete chunks even when a later chunk is
                 * malformed: the consumer's receipt must reflect what was
                 * actually received before the typed failure. */
                if (decoded.size() > body_emitted) {
                    const std::string_view fresh(decoded.data() + body_emitted,
                                                 decoded.size() - body_emitted);
                    body_emitted = decoded.size();
                    if (!feed(fresh)) return SubqStatus::ETransport;
                }
                if (!decode_ok) {
                    ::close(fd);
                    error_code = "invalid_chunked";
                    return SubqStatus::EProtocol;
                }
                if (complete) break;
            } else if (content_length != std::string::npos) {
                const size_t available = std::min(body_raw.size(), content_length);
                if (available > body_emitted) {
                    const std::string_view fresh(body_raw.data() + body_emitted,
                                                 available - body_emitted);
                    body_emitted = available;
                    if (!feed(fresh)) return SubqStatus::ETransport;
                }
                if (body_raw.size() >= content_length) break;
            } else if (body_raw.size() > body_emitted) {
                const std::string_view fresh(body_raw.data() + body_emitted,
                                             body_raw.size() - body_emitted);
                body_emitted = body_raw.size();
                if (!feed(fresh)) return SubqStatus::ETransport;
            }
        }
    }

    if (conn.ssl != nullptr) {
        (void)SSL_shutdown(conn.ssl);
    }
    ::close(fd);

    if (header_end == std::string::npos) {
        error_code = "malformed_response";
        error_message = "no HTTP header terminator in response";
        return SubqStatus::EProtocol;
    }

    out.status = parse_status_line(std::string_view(raw).substr(0, header_end));
    if (out.status == 0) {
        error_code = "malformed_status_line";
        return SubqStatus::EProtocol;
    }

    const std::string_view body_raw(raw.data() + header_end + 4, raw.size() - header_end - 4);
    if (chunked) {
        bool complete = false;
        if (!decode_chunked(body_raw, out.body, complete) || !complete) {
            error_code = "invalid_chunked";
            return SubqStatus::EProtocol;
        }
    } else if (content_length != std::string::npos) {
        if (body_raw.size() < content_length) {
            error_code = "truncated_body";
            return SubqStatus::ETransport;
        }
        out.body = std::string(body_raw.substr(0, content_length));
    } else {
        out.body = std::string(body_raw);
    }
    return SubqStatus::OK;
}

/* Deterministic exponential backoff for retry number `retry_index` (1-based):
 * base, 2*base, 4*base, ... capped at retry_backoff_max_ms. */
uint32_t retry_delay_ms(const SubqConfig& cfg, uint32_t retry_index) {
    const uint64_t cap = cfg.retry_backoff_max_ms > 0 ? cfg.retry_backoff_max_ms
                                                     : cfg.retry_backoff_base_ms;
    uint64_t delay = cfg.retry_backoff_base_ms;
    for (uint32_t i = 1; i < retry_index; ++i) {
        if (delay >= cap) return static_cast<uint32_t>(cap);
        delay *= 2;
    }
    return static_cast<uint32_t>(std::min(delay, cap));
}

bool lease_expired(const SubqConfig& cfg, int64_t now_epoch_s) {
    return cfg.lease_expires_at_unix > 0 && now_epoch_s >= cfg.lease_expires_at_unix;
}

/* "lease_expired", "lease-expired" or "lease expired", case-insensitive. */
bool lease_expiry_token(std::string_view text) {
    const std::string lower = to_lower_ascii(text);
    return lower.find("lease_expired") != std::string::npos ||
           lower.find("lease-expired") != std::string::npos ||
           lower.find("lease expired") != std::string::npos;
}

CallOutcome perform_call(const SubqConfig& cfg,
                         const std::string& method,
                         const std::string& endpoint,
                         const std::string& request_body,
                         const BodySink* body_sink = nullptr) {
    CallOutcome out;
    const ParsedUrl url = parse_url(cfg.base_url);
    std::string code;
    std::string message;
    const SubqStatus egress = check_egress(cfg, url, code, message);
    if (egress != SubqStatus::OK) {
        out.status = egress;
        out.error_code = std::move(code);
        out.error_message = std::move(message);
        return out;
    }
    if (!cfg.transport && is_retired_subq_host(url.host)) {
        out.status = SubqStatus::EgressDenied;
        out.error_code = "NODATA:provider-retired:subq";
        out.error_message = "NODATA:provider-retired:subq";
        return out;
    }
    if (lease_expired(cfg, static_cast<int64_t>(std::time(nullptr)))) {
        out.status = SubqStatus::ELeaseExpired;
        out.error_code = "lease-expired";
        out.error_message = "provider lease expired at epoch " +
                            std::to_string(cfg.lease_expires_at_unix);
        return out;
    }
    const std::string api_key = api_key_from_env(cfg);
    if (api_key.empty()) {
        out.status = SubqStatus::NoApiKey;
        out.error_code = "missing_api_key";
        out.error_message = "environment variable " + cfg.api_key_env + " is not set";
        return out;
    }

    const uint32_t max_attempts = cfg.max_http_attempts == 0 ? 1 : cfg.max_http_attempts;
    RawHttpResponse response;
    std::string tls_sha;
    for (uint32_t attempt = 1;; ++attempt) {
        out.attempts = attempt;
        if (cfg.transport) {
            /* Mock transport: no socket is ever opened. */
            const WireRequest wire = build_wire_request(
                url, method, endpoint, api_key, request_body,
                cfg.extra_headers.empty() ? nullptr : &cfg.extra_headers);
            const SubqTransportRequest request = transport_request_from_wire(url, wire);
            SubqTransportResponse mock;
            try {
                mock = cfg.transport(request);
            } catch (const std::exception& e) {
                /* An exception text is captured output: never let a secret
                 * ride out inside it. */
                out.status = SubqStatus::ETransport;
                out.error_code = "transport_exception";
                out.error_message = redact_secret(e.what(), api_key);
                return out;
            } catch (...) {
                out.status = SubqStatus::ETransport;
                out.error_code = "transport_exception";
                out.error_message = "provider transport threw an unknown exception";
                return out;
            }
            response.status = mock.http_status;
            response.body = std::move(mock.body);
            tls_sha = std::move(mock.tls_cert_sha256);
            if (mock.status != SubqStatus::OK) {
                out.status = mock.status;
                out.error_code = redact_secret(mock.error_code, api_key);
                out.error_message = redact_secret(mock.error_message, api_key);
                return out;
            }
            /* The test transport delivers the whole body at once; the sink
             * still sees it in order and can abort. */
            if (body_sink != nullptr && response.status >= 200 && response.status < 300) {
                if (!(*body_sink)(response.body)) {
                    out.status = SubqStatus::ETransport;
                    out.error_code = "stream_aborted";
                    out.error_message = "stream consumer aborted the read";
                    return out;
                }
            }
        } else {
            const SubqStatus transport =
                http_request(cfg, url, method, endpoint, api_key, request_body, response,
                             &tls_sha, code, message,
                             cfg.extra_headers.empty() ? nullptr : &cfg.extra_headers,
                             body_sink);
            if (transport != SubqStatus::OK) {
                out.status = transport;
                out.error_code = redact_secret(code, api_key);
                out.error_message = redact_secret(message, api_key);
                return out;
            }
        }

        /* Bounded retry on 429 only. Every other status (401 included) is
         * returned immediately; the pool's own transport owns 5xx failover. */
        if (response.status == 429 && attempt < max_attempts) {
            const uint32_t delay = retry_delay_ms(cfg, attempt);
            out.retry_delays_ms.push_back(delay);
            if (delay > 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(delay));
            }
            continue;
        }
        break;
    }

    /* A transport that reports success without any HTTP status delivered no
     * response. Never mint an OK result - or a hash of an empty body - for a
     * call that produced no HTTP response: it is a typed transport failure. */
    if (response.status <= 0) {
        out.status = SubqStatus::ETransport;
        out.error_code = "no_http_response";
        out.error_message = "transport returned success without an HTTP status";
        out.tls_cert_sha256 = std::move(tls_sha);
        return out;
    }

    out.tls_cert_sha256 = std::move(tls_sha);
    out.http_status = response.status;
    out.body = std::move(response.body);
    out.response_sha256 = cyber::core::sha256_hex(out.body);

    if (out.http_status >= 400) {
        const SubqChatResult parsed = parse_chat_response(out.body, out.http_status);
        out.status = parsed.status;
        out.error_code = redact_secret(parsed.error_code, api_key);
        out.error_message = redact_secret(parsed.error_message, api_key);
        /* A provider-reported expired lease is credential-fatal, whatever the
         * HTTP status: type it canonically and never retry it. */
        if (lease_expiry_token(out.error_code) || lease_expiry_token(out.error_message)) {
            out.status = SubqStatus::ELeaseExpired;
            out.error_code = "lease-expired";
        }
        /* Every HTTP failure carries its real status in the error code
         * ("http_503:<provider-code>", "http_400:server_error",
         * "http_429:FreeUsageLimitError") so a caller/transport retry can
         * classify on the status instead of guessing from the body, and a
         * receipt can never show an opaque EHttp. The provider's own code is
         * preserved after the status. A canonicalized lease expiry keeps its
         * own code (it is credential-fatal, not a generic HTTP failure). */
        if (out.http_status >= 400 && out.status != SubqStatus::ELeaseExpired) {
            if (out.status == SubqStatus::OK || out.status == SubqStatus::EProtocol) {
                out.status = SubqStatus::EHttp;
            }
            if (out.error_code.rfind("http_", 0) != 0) {
                out.error_code = "http_" + std::to_string(out.http_status) +
                                 (out.error_code.empty() ? std::string()
                                                         : ":" + out.error_code);
            }
        }
    }
    return out;
}

bool valid_conversation_id(std::string_view id) {
    if (id.empty() || id.size() > 256) return false;
    for (const char c : id) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (!(std::isalnum(u) || c == '-' || c == '_' || c == '.')) return false;
    }
    return true;
}

SubqChatResult conversation_result(const std::string& hns_id, const CallOutcome& outcome,
                                   const std::string& api_key) {
    SubqChatResult result;
    result.hns_id = hns_id;
    result.status = outcome.status;
    result.http_status = outcome.http_status;
    result.response_sha256 = outcome.response_sha256;
    result.tls_cert_sha256 = outcome.tls_cert_sha256;
    result.error_code = redact_secret(outcome.error_code, api_key);
    result.error_message = redact_secret(outcome.error_message, api_key);
    result.http_attempts = outcome.attempts;
    result.retry_delays_ms = outcome.retry_delays_ms;
    if (outcome.status == SubqStatus::OK && outcome.http_status >= 200 &&
        outcome.http_status < 300) {
        result.content = outcome.body;
    }
    return result;
}

/* -------------------------------------------------------------- TOML --- */

std::string strip_toml_comment(std::string_view line) {
    bool in_string = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (c == '"') in_string = !in_string;
        else if (c == '#' && !in_string) return std::string(line.substr(0, i));
    }
    return std::string(line);
}

std::string unquote_toml(std::string_view value) {
    const std::string v = trim_ascii(value);
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"') return v.substr(1, v.size() - 2);
    return v;
}

std::vector<std::string> parse_toml_string_array(std::string_view value) {
    std::vector<std::string> out;
    const std::string v = trim_ascii(value);
    size_t pos = 0;
    while (pos < v.size()) {
        const size_t open = v.find('"', pos);
        if (open == std::string::npos) break;
        const size_t close = v.find('"', open + 1);
        if (close == std::string::npos) break;
        out.push_back(v.substr(open + 1, close - open - 1));
        pos = close + 1;
    }
    return out;
}

/* ------------------------------------------------- prefix accounting --- */

/* Stable prefix text: role and content of every message before the varying
 * suffix, separated by NUL so "ab"+"c" and "a"+"bc" never collide. */
ContextRole context_role_for_subq(std::string_view role) {
    if (role == "system") return ContextRole::SYSTEM;
    if (role == "assistant") return ContextRole::ASSISTANT;
    if (role == "tool") return ContextRole::TOOL;
    return ContextRole::USER;
}

std::string subq_role_for_context(ContextRole role) {
    switch (role) {
        case ContextRole::SYSTEM:    return "system";
        case ContextRole::USER:      return "user";
        case ContextRole::ASSISTANT: return "assistant";
        case ContextRole::TOOL:      return "tool";
        case ContextRole::DIGEST:    return "system";
    }
    return "user";
}

/* Pins the system prompt and the current (last user) task, exactly like the
 * LM Studio path, so both providers share one assembly policy. */
std::vector<ContextMessage> subq_context_messages(const std::vector<SubqMessage>& messages) {
    std::vector<ContextMessage> out;
    out.reserve(messages.size());
    size_t last_user = messages.size();
    for (size_t i = 0; i < messages.size(); ++i) {
        if (messages[i].role == "user") last_user = i;
    }
    for (size_t i = 0; i < messages.size(); ++i) {
        ContextMessage m;
        m.id = "subq-" + std::to_string(i + 1);
        m.role = context_role_for_subq(messages[i].role);
        m.content = messages[i].content;
        if (m.role == ContextRole::SYSTEM) {
            m.pinned = true;
            m.pinned_reason = "system prompt";
        } else if (i == last_user) {
            m.pinned = true;
            m.pinned_reason = "current task";
        }
        out.push_back(std::move(m));
    }
    return out;
}

std::vector<SubqMessage> subq_messages_from_context(
    const std::vector<ContextMessage>& messages) {
    std::vector<SubqMessage> out;
    out.reserve(messages.size());
    for (const auto& m : messages) {
        out.push_back({subq_role_for_context(m.role), m.content});
    }
    return out;
}

std::string join_prefix(const std::vector<SubqMessage>& messages, size_t count) {
    std::string out;
    for (size_t i = 0; i < count && i < messages.size(); ++i) {
        out += messages[i].role;
        out.push_back('\0');
        out += messages[i].content;
        out.push_back('\0');
    }
    return out;
}

/* Conversations item array for messages [begin, end): one message item each.
 * Shape follows the OpenAI-style message envelope; the provider rejects an
 * unsupported shape with a typed HTTP error rather than silent data loss. */
std::string messages_items_json(const std::vector<SubqMessage>& messages, size_t begin,
                                size_t end) {
    std::string out = "[";
    bool first = true;
    for (size_t i = begin; i < end && i < messages.size(); ++i) {
        if (!first) out.push_back(',');
        first = false;
        out += "{\"type\":\"message\",\"role\":\"";
        out += json_escape(messages[i].role);
        out += "\",\"content\":\"";
        out += json_escape(messages[i].content);
        out += "\"}";
    }
    out.push_back(']');
    return out;
}

/* ------------------------------------------------------- fence scan --- */

struct FenceInfo {
    bool        found = false;
    bool        balanced = false;
    size_t      open = 0;
    size_t      body_begin = 0;
    size_t      close = 0;
    size_t      after = 0;
    std::string language;
    std::string body;
};

FenceInfo scan_first_fence(std::string_view text, size_t from = 0) {
    FenceInfo out;
    const size_t open = text.find("```", from);
    if (open == std::string_view::npos) return out;
    out.found = true;
    out.open = open;
    const size_t nl = text.find('\n', open + 3);
    if (nl == std::string_view::npos) return out; // language line never ended
    out.language = trim_ascii(text.substr(open + 3, nl - (open + 3)));
    out.body_begin = nl + 1;
    const size_t close = text.find("```", out.body_begin);
    if (close == std::string_view::npos) return out;
    out.close = close;
    out.after = close + 3;
    out.body = std::string(text.substr(out.body_begin, close - out.body_begin));
    out.balanced = true;
    return out;
}

/* Index one past the '}' that closes the object starting at s[start]. */
size_t matching_brace_end(std::string_view s, size_t start) {
    int  depth = 0;
    bool in_str = false;
    bool esc = false;
    for (size_t i = start; i < s.size(); ++i) {
        const char c = s[i];
        if (in_str) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') {
            in_str = true;
        } else if (c == '{') {
            ++depth;
        } else if (c == '}') {
            --depth;
            if (depth == 0) return i + 1;
            if (depth < 0) return std::string_view::npos;
        }
    }
    return std::string_view::npos;
}

} // namespace

/* ----------------------------------------------------------- public --- */

std::string redact_secret(std::string_view text, std::string_view secret) {
    if (secret.empty()) return std::string(text);
    std::string out;
    out.reserve(text.size());
    size_t pos = 0;
    while (pos < text.size()) {
        const size_t hit = text.find(secret, pos);
        if (hit == std::string_view::npos) {
            out.append(text.substr(pos));
            break;
        }
        out.append(text.substr(pos, hit - pos));
        out += "[REDACTED]";
        pos = hit + secret.size();
    }
    return out;
}

SubqTlsPolicy subq_tls_policy() noexcept {
    SubqTlsPolicy policy;
    policy.verify_peer = true;
    policy.verify_none = false;
    policy.hostname_check = true;
    policy.system_trust_store = true;
    return policy;
}

int subq_tls_verify_mode() noexcept {
    /* Peer verification is the only mode this transport ever requests. */
    return SSL_VERIFY_PEER;
}

bool provider_https_get(const std::string&                        url,
                        const std::map<std::string, std::string>& headers,
                        int*                                      status,
                        std::string*                              body,
                        std::string*                              err) {
    if (status != nullptr) *status = 0;
    if (body != nullptr) body->clear();
    if (err != nullptr) err->clear();

    const ParsedUrl parsed = parse_url(url);
    SubqConfig cfg;
    cfg.base_url = url;
    if (parsed.valid) cfg.allowed_hosts = {parsed.host};
    cfg.connect_timeout_ms = 5000;
    /* Discovery is a startup enrichment: bound the read, never the 10 min
     * synthesis timeout. */
    cfg.read_timeout_ms = 30000;

    std::string code;
    std::string message;
    const SubqStatus egress = check_egress(cfg, parsed, code, message);
    if (egress != SubqStatus::OK) {
        if (err != nullptr) *err = "NODATA:" + code;
        return false;
    }
    if (is_retired_subq_host(parsed.host)) {
        if (err != nullptr) *err = "NODATA:provider-retired:subq";
        return false;
    }

    std::string api_key;
    std::map<std::string, std::string> extra;
    for (const auto& [name, value] : headers) {
        if (to_lower_ascii(name) == "authorization") {
            constexpr std::string_view kBearer = "Bearer ";
            api_key = value.rfind(kBearer, 0) == 0 ? value.substr(kBearer.size()) : value;
        } else {
            extra[name] = value;
        }
    }

    RawHttpResponse response;
    const SubqStatus transport =
        http_request(cfg, parsed, "GET", "", api_key, "", response, nullptr, code, message, &extra);
    if (transport != SubqStatus::OK) {
        if (err != nullptr) {
            *err = std::string("NODATA:") + subq_status_name(transport) +
                   (code.empty() ? std::string() : ":" + code);
        }
        return false;
    }
    if (status != nullptr) *status = response.status;
    if (body != nullptr) *body = std::move(response.body);
    return true;
}

/* ===================== Provider context windows ===================== */

const char* context_provider_name(ContextProviderKind kind) noexcept {
    switch (kind) {
        case ContextProviderKind::Subq:     return "subq";
        case ContextProviderKind::LmStudio: return "lmstudio";
        case ContextProviderKind::Unknown:  return "unknown";
    }
    return "unknown";
}

uint64_t ProviderContextSpec::budget_tokens() const noexcept {
    if (window_tokens <= reserve_tokens) return 0;
    const uint64_t usable = window_tokens - reserve_tokens;
    const double   pct = (high_water_pct > 0.0 && high_water_pct <= 1.0) ? high_water_pct : 1.0;
    return static_cast<uint64_t>(static_cast<double>(usable) * pct);
}

ContextWindowResolution provider_context_window(ContextProviderKind provider,
                                                uint64_t discovered_window_tokens,
                                                std::string_view model) {
    ContextWindowResolution out;
    out.spec.provider = provider;
    out.spec.model = std::string(model);
    out.spec.high_water_pct = kProviderHighWaterPct;

    switch (provider) {
        case ContextProviderKind::Subq:
            out.known = true;
            if (out.spec.model.empty()) out.spec.model = "subq-savant-1.4";
            out.spec.window_tokens = kSubqSavant14WindowTokens;
            out.spec.reserve_tokens = kSubqContextReserveTokens;
            /* Operator-stated, not independently verified by this repo. */
            out.spec.window_operator_provided = true;
            out.spec.source = "operator-stated";
            return out;
        case ContextProviderKind::LmStudio:
            out.spec.reserve_tokens = kLmStudioContextReserveTokens;
            if (discovered_window_tokens > 0) {
                out.known = true;
                out.spec.window_tokens = discovered_window_tokens;
                out.spec.source = "server:/api/v0/models";
            } else {
                out.spec.window_tokens = kLmStudioDefaultWindowTokens;
                out.spec.source = "documented-default";
                out.nodata_reason = "NODATA:window-unknown";
            }
            return out;
        case ContextProviderKind::Unknown:
            break;
    }
    out.spec.window_tokens = kUnknownProviderWindowTokens;
    out.spec.reserve_tokens = kUnknownProviderReserveTokens;
    out.spec.source = "documented-default";
    out.nodata_reason = "NODATA:window-unknown";
    return out;
}

/* ===================== Hierarchical context ===================== */

const char* context_level_name(ContextLevel level) noexcept {
    switch (level) {
        case ContextLevel::Repo:     return "repo";
        case ContextLevel::Module:   return "module";
        case ContextLevel::File:     return "file";
        case ContextLevel::Function: return "function";
    }
    return "function";
}

namespace {

std::string hierarchy_digest(std::string_view digest, size_t max_bytes) {
    if (max_bytes == 0) return {};
    if (digest.size() <= max_bytes) return std::string(digest);
    if (max_bytes <= 3) return std::string(digest.substr(0, max_bytes));
    std::string out(digest.substr(0, max_bytes - 3));
    out += "...";
    return out;
}

uint64_t hierarchy_node_tokens(const ContextNode& node) {
    return cyber::context::estimate_tokens(node.digest);
}

std::string hierarchy_tag_key(ContextLevel level, std::string_view tag) {
    std::string key = std::to_string(static_cast<unsigned>(level));
    key.push_back('\x1f');
    key.append(tag);
    return key;
}

} // namespace

HierarchicalContextIndex::HierarchicalContextIndex(size_t digest_max_bytes)
    /* A digest shorter than 8 bytes cannot carry a provenance anchor plus an
     * ellipsis, so the bound is clamped rather than silently losing the
     * anchor entirely. */
    : digest_max_bytes_(digest_max_bytes < 8 ? 8 : digest_max_bytes) {}

void HierarchicalContextIndex::add_node(ContextNode node) {
    node.digest = hierarchy_digest(node.digest, digest_max_bytes_);
    const auto it = index_.find(node.id);
    if (it != index_.end()) {
        nodes_[it->second] = std::move(node);
        return;
    }
    index_.emplace(node.id, nodes_.size());
    nodes_.push_back(std::move(node));
}

void HierarchicalContextIndex::add_function(std::string_view repo_id,
                                            std::string_view module_path,
                                            std::string_view file_path,
                                            std::string_view function_name,
                                            std::string_view function_digest) {
    const std::string repo(repo_id);
    const std::string module(module_path);
    const std::string file(file_path);
    const std::string fn(function_name);
    const std::string module_tag = "module:" + module;

    ContextNode repo_node;
    repo_node.id = repo;
    repo_node.level = ContextLevel::Repo;
    repo_node.path = repo;
    repo_node.digest = "[repo] anchor=" + repo;
    repo_node.tags = {"repo:" + repo};
    add_node(std::move(repo_node));

    ContextNode module_node;
    module_node.id = "module:" + module;
    module_node.level = ContextLevel::Module;
    module_node.parent_id = repo;
    module_node.path = module;
    module_node.digest = "[module] anchor=" + module;
    module_node.tags = {module_tag};
    add_node(std::move(module_node));

    ContextNode file_node;
    file_node.id = "file:" + file;
    file_node.level = ContextLevel::File;
    file_node.parent_id = "module:" + module;
    file_node.path = file;
    file_node.digest = "[file] anchor=" + file;
    file_node.tags = {module_tag};
    add_node(std::move(file_node));

    ContextNode fn_node;
    fn_node.id = "fn:" + file + "#" + fn;
    fn_node.level = ContextLevel::Function;
    fn_node.parent_id = "file:" + file;
    fn_node.path = file + "#" + fn;
    fn_node.digest = "[fn] anchor=" + fn_node.path + " :: " + std::string(function_digest);
    fn_node.tags = {module_tag};
    add_node(std::move(fn_node));
}

const ContextNode* HierarchicalContextIndex::find(std::string_view id) const {
    const auto it = index_.find(std::string(id));
    if (it == index_.end()) return nullptr;
    return &nodes_[it->second];
}

uint64_t HierarchicalContextIndex::total_tokens() const noexcept {
    uint64_t total = 0;
    for (const auto& node : nodes_) total += hierarchy_node_tokens(node);
    return total;
}

HierarchyExpansion HierarchicalContextIndex::expand(
    std::string_view target_id, const ExpansionOptions& options) const {
    HierarchyExpansion out;
    const auto start_it = index_.find(std::string(target_id));
    if (start_it == index_.end()) {
        out.nodata_reason = "NODATA:target-not-found";
        return out;
    }
    const size_t start = start_it->second;

    /* Adjacency, built once per expansion: hierarchy edges (parent, child,
     * sibling) and same-level shared-tag edges (MAG proximity). */
    std::unordered_map<std::string, std::vector<size_t>> children;
    std::unordered_map<std::string, std::vector<size_t>> tag_groups;
    for (size_t i = 0; i < nodes_.size(); ++i) {
        if (!nodes_[i].parent_id.empty()) children[nodes_[i].parent_id].push_back(i);
        for (const auto& tag : nodes_[i].tags) {
            tag_groups[hierarchy_tag_key(nodes_[i].level, tag)].push_back(i);
        }
    }

    constexpr uint32_t kUnreached = 0xFFFFFFFFu;
    std::vector<uint32_t> distance(nodes_.size(), kUnreached);
    std::vector<size_t>   frontier;
    distance[start] = 0;
    frontier.push_back(start);

    auto enqueue = [&](size_t idx, uint32_t next_distance) {
        if (distance[idx] == kUnreached) {
            distance[idx] = next_distance;
            frontier.push_back(idx);
        }
    };

    for (size_t qi = 0; qi < frontier.size(); ++qi) {
        const size_t   cur = frontier[qi];
        const uint32_t d = distance[cur];
        if (d >= options.max_hops) continue;

        const std::string& parent_id = nodes_[cur].parent_id;
        if (options.include_ancestors && !parent_id.empty()) {
            const auto p = index_.find(parent_id);
            if (p != index_.end()) enqueue(p->second, d + 1);
        }
        const auto child_it = children.find(nodes_[cur].id);
        if (options.include_descendants && child_it != children.end()) {
            for (size_t child : child_it->second) enqueue(child, d + 1);
        }
        if (options.include_siblings && !parent_id.empty()) {
            const auto sib_it = children.find(parent_id);
            if (sib_it != children.end()) {
                for (size_t sib : sib_it->second) {
                    if (sib != cur) enqueue(sib, d + 1);
                }
            }
        }
        if (options.include_tag_neighbours) {
            for (const auto& tag : nodes_[cur].tags) {
                const auto group = tag_groups.find(hierarchy_tag_key(nodes_[cur].level, tag));
                if (group == tag_groups.end()) continue;
                for (size_t peer : group->second) {
                    if (peer != cur) enqueue(peer, d + 1);
                }
            }
        }
    }

    std::vector<size_t> reachable;
    for (size_t i = 0; i < nodes_.size(); ++i) {
        if (distance[i] != kUnreached) reachable.push_back(i);
    }
    std::sort(reachable.begin(), reachable.end(), [&](size_t a, size_t b) {
        if (distance[a] != distance[b]) return distance[a] < distance[b];
        if (nodes_[a].level != nodes_[b].level) {
            return static_cast<unsigned>(nodes_[a].level) < static_cast<unsigned>(nodes_[b].level);
        }
        return nodes_[a].id < nodes_[b].id;
    });

    bool levels[4] = {false, false, false, false};
    for (size_t idx : reachable) {
        const bool is_target = idx == start;
        const uint64_t tokens = hierarchy_node_tokens(nodes_[idx]);
        if (!is_target) {
            if (options.max_nodes > 0 && out.nodes.size() >= options.max_nodes) {
                out.truncated = true;
                continue;
            }
            if (out.tokens + tokens > options.token_budget) {
                out.truncated = true;
                continue;
            }
        } else if (tokens > options.token_budget) {
            /* The target is the pinned goal: keep it, but refuse to claim a
             * budget-respecting selection. */
            out.nodata_reason = "NODATA:budget-too-small-for-target";
        }
        out.ids.push_back(nodes_[idx].id);
        out.nodes.push_back(nodes_[idx]);
        out.tokens += tokens;
        out.max_hop_reached = std::max(out.max_hop_reached, distance[idx]);
        levels[static_cast<unsigned>(nodes_[idx].level)] = true;
    }
    out.target_resolved = !out.ids.empty() && out.ids.front() == nodes_[start].id;
    for (const bool level : levels) {
        if (level) ++out.levels_expanded;
    }
    return out;
}

std::string HierarchicalContextIndex::serialize(const HierarchyExpansion* expansion) const {
    std::string out;
    auto append = [&](const ContextNode& node) {
        out += node.id;
        out.push_back('\t');
        out += context_level_name(node.level);
        out.push_back('\t');
        out += node.parent_id;
        out.push_back('\t');
        out += node.path;
        out.push_back('\t');
        out += node.digest;
        for (const auto& tag : node.tags) {
            out.push_back('\x1f');
            out += tag;
        }
        out.push_back('\n');
    };
    if (expansion != nullptr) {
        for (const auto& node : expansion->nodes) append(node);
        return out;
    }
    std::vector<const ContextNode*> sorted;
    sorted.reserve(nodes_.size());
    for (const auto& node : nodes_) sorted.push_back(&node);
    std::sort(sorted.begin(), sorted.end(), [](const ContextNode* a, const ContextNode* b) {
        return a->id < b->id;
    });
    for (const ContextNode* node : sorted) append(*node);
    return out;
}

SubqStatus validate_chat_options(const SubqChatOptions& options,
                                 std::string*           error_code,
                                 std::string*           error_message) {
    auto fail = [&](const char* code, const std::string& message) {
        if (error_code != nullptr) *error_code = code;
        if (error_message != nullptr) *error_message = message;
        return SubqStatus::EProtocol;
    };
    if (!options.reasoning_effort.empty() && options.reasoning_effort != "low" &&
        options.reasoning_effort != "medium" && options.reasoning_effort != "high" &&
        options.reasoning_effort != "max") {
        return fail("unsupported_value",
                    "reasoning_effort must be empty|low|medium|high|max (got '" +
                        options.reasoning_effort + "')");
    }
    if (options.max_tokens < 0) {
        return fail("invalid_max_tokens", "max_tokens must be >= 0");
    }
    if (options.top_p < -1.0 || options.top_p > 1.0) {
        return fail("invalid_top_p", "top_p must be within [0,1]");
    }
    if (options.seed < -1) {
        return fail("invalid_seed", "seed must be >= 0 when set");
    }
    if (options.stop.size() > 4) {
        return fail("invalid_stop", "at most 4 stop sequences are supported");
    }
    for (const auto& stop : options.stop) {
        if (stop.empty()) {
            return fail("invalid_stop", "stop sequences must be non-empty");
        }
        if (stop.size() > 256) {
            return fail("invalid_stop", "stop sequences must be <= 256 bytes");
        }
    }
    if (error_code != nullptr) error_code->clear();
    if (error_message != nullptr) error_message->clear();
    return SubqStatus::OK;
}

namespace {

/* SubQ Savant (and its -latest alias) accepts only low|high|max: "medium" is
 * an HTTP 400 unsupported_value at the provider. Other OpenAI-compatible
 * surfaces served through this same client may accept it, so the restriction
 * is MODEL-specific rather than global to validate_chat_options(). */
bool is_subq_savant_model(std::string_view model) {
    return model.rfind("subq-savant", 0) == 0;
}

SubqStatus validate_model_chat_options(std::string_view model,
                                       const SubqChatOptions& options,
                                       std::string* error_code,
                                       std::string* error_message) {
    if (!is_subq_savant_model(model) || options.reasoning_effort != "medium") {
        return SubqStatus::OK;
    }
    if (error_code != nullptr) *error_code = "unsupported_value";
    if (error_message != nullptr) {
        *error_message =
            "reasoning_effort 'medium' is not supported by SubQ Savant (low|high|max)";
    }
    return SubqStatus::EProtocol;
}

} // namespace

TokenCapDecision derive_token_caps(const TokenCapInputs& inputs) noexcept {
    TokenCapDecision out;

    /* An unknown window is not a zero: use the documented conservative
     * provider default and carry the typed absence. */
    uint64_t window = inputs.context_window_tokens;
    if (window == 0) {
        window = kUnknownProviderWindowTokens;
        out.nodata = "NODATA:window-unknown";
    }

    const uint64_t context_cap = window / kOutputContextShareDivisor;
    if (inputs.model_max_output_tokens > 0) {
        out.ceiling_tokens = std::min<uint64_t>(inputs.model_max_output_tokens, context_cap);
        out.source         = "model-declared";
    } else {
        out.ceiling_tokens = std::min<uint64_t>(context_cap, kUndeclaredOutputDefaultTokens);
        out.source         = "context-derived";
        if (out.nodata.empty()) out.nodata = "NODATA:model-output-limit-undeclared";
    }
    /* A window so small that a quarter is below the safety floor still gets a
     * non-zero cap: the floor is bounded by the ceiling, never above it. */
    if (out.ceiling_tokens == 0) out.ceiling_tokens = 1;
    const uint64_t floor = std::min<uint64_t>(inputs.floor_tokens, out.ceiling_tokens);

    out.out_cap_tokens =
        inputs.task_need_tokens > 0
            ? std::clamp<uint64_t>(inputs.task_need_tokens, floor, out.ceiling_tokens)
            : out.ceiling_tokens;

    /* The reasoning share is reserved INSIDE the output cap: a reasoning model
     * must be able to think for a meaningful part of its answer budget. */
    const uint64_t think_floor = std::min<uint64_t>(kMinThinkingTokens, out.out_cap_tokens);
    out.thinking_cap_tokens =
        std::clamp<uint64_t>(out.out_cap_tokens / kReasoningShareDivisor, think_floor,
                             out.out_cap_tokens);
    return out;
}

uint64_t subq_output_cap_tokens(const SubqConfig& cfg) noexcept {
    if (cfg.max_output_tokens > 0) return static_cast<uint64_t>(cfg.max_output_tokens);
    const uint64_t window = cfg.context_window_override_tokens > 0
                                ? cfg.context_window_override_tokens
                                : kSubqSavant14WindowTokens;
    return derive_token_caps({window, cfg.model_max_output_tokens, 0, kMinSafeOutputTokens})
        .out_cap_tokens;
}

SubqChatOptions govern_chat_options(const SubqConfig& cfg, SubqChatOptions options) {
    if (cfg.max_output_tokens > 0) {
        /* Explicit operator bound: honoured verbatim (a caller may still ask
         * for less, never more). */
        if (options.max_tokens <= 0 || options.max_tokens > cfg.max_output_tokens) {
            options.max_tokens = cfg.max_output_tokens;
        }
    } else {
        /* 0 = derive. options.max_tokens is the task's need; a 0 need means
         * "no specific need" and receives the model's full ceiling. A tiny
         * request is raised to the safety floor, never sent as-is. */
        const uint64_t window =
            cfg.context_window_override_tokens > 0 ? cfg.context_window_override_tokens
                                                   : kSubqSavant14WindowTokens;
        const TokenCapDecision caps =
            derive_token_caps({window, cfg.model_max_output_tokens,
                               options.max_tokens > 0
                                   ? static_cast<uint64_t>(options.max_tokens)
                                   : 0,
                               kMinSafeOutputTokens});
        options.max_tokens = static_cast<int>(std::min<uint64_t>(
            caps.out_cap_tokens, static_cast<uint64_t>(std::numeric_limits<int>::max())));
    }
    for (const auto& stop : cfg.stop_sequences) {
        if (stop.empty()) continue;
        if (std::find(options.stop.begin(), options.stop.end(), stop) == options.stop.end()) {
            options.stop.push_back(stop);
        }
    }
    return options;
}

std::string build_chat_request_json(const SubqConfig&              cfg,
                                    const std::vector<SubqMessage>& messages,
                                    const SubqChatOptions&         options,
                                    bool                           stream) {
    std::string out;
    out.reserve(256 + messages.size() * 64);
    out += "{\"model\":\"";
    out += json_escape(cfg.model);
    out += "\",\"messages\":[";
    for (size_t i = 0; i < messages.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += "{\"role\":\"";
        out += json_escape(messages[i].role);
        out += "\",\"content\":\"";
        out += json_escape(messages[i].content);
        out += "\"}";
    }
    out += "]";
    if (!options.reasoning_effort.empty()) {
        out += ",\"reasoning_effort\":\"";
        out += json_escape(options.reasoning_effort);
        out += "\"";
    }
    if (options.max_tokens > 0) {
        out += ",\"max_tokens\":";
        out += std::to_string(options.max_tokens);
    }
    if (options.top_p >= 0) {
        char buffer[64];
        std::snprintf(buffer, sizeof(buffer), "%.6g", options.top_p);
        out += ",\"top_p\":";
        out += buffer;
    }
    if (options.seed >= 0) {
        out += ",\"seed\":";
        out += std::to_string(options.seed);
    }
    if (!options.stop.empty()) {
        out += ",\"stop\":[";
        for (size_t i = 0; i < options.stop.size(); ++i) {
            if (i > 0) out.push_back(',');
            out += "\"";
            out += json_escape(options.stop[i]);
            out += "\"";
        }
        out.push_back(']');
    }
    out += stream ? ",\"stream\":true}" : ",\"stream\":false}";
    return out;
}

namespace {

/* Reasoning-channel split for one reply.
 *
 *   - no think tag: content is the answer. A non-reasoning model is NEVER an
 *     abort for omitting </think>;
 *   - a complete  thinking...</think>: the inner text moves to reasoning and
 *     the remaining text stays as content;
 *   - an unterminated tag: content passes through unchanged (never truncated,
 *     never an abort);
 *   - a separate reasoning/reasoning_content field (already in
 *     result->reasoning) is kept as its own channel; an inline block appends to
 *     it rather than overwriting it.
 */
void split_inline_reasoning(SubqChatResult* result) {
    if (result == nullptr) return;
    const std::string& text = result->content;
    const std::size_t  open = text.find("<think");
    const std::size_t  close = text.find("</think");
    if (open == std::string::npos || close == std::string::npos || close < open) return;
    const std::size_t reasoning_begin = text.find('>', open);
    const std::size_t content_begin = text.find('>', close);
    if (reasoning_begin == std::string::npos || content_begin == std::string::npos ||
        reasoning_begin >= close) {
        return;
    }
    std::string inline_reasoning =
        text.substr(reasoning_begin + 1, close - (reasoning_begin + 1));
    std::string answer = text.substr(content_begin + 1);
    if (!result->reasoning.empty() && !inline_reasoning.empty()) {
        result->reasoning.push_back('\n');
    }
    result->reasoning += inline_reasoning;
    result->content = std::move(answer);
}

} // namespace

std::string normalize_finish_reason(std::string_view raw, SubqFinishReason* kind) {
    auto set_kind = [kind](SubqFinishReason value) {
        if (kind != nullptr) *kind = value;
    };
    const std::string token = to_lower_ascii(trim_ascii(raw));
    if (token.empty() || token == "null") {
        set_kind(SubqFinishReason::NotReported);
        return "NODATA:finish-reason-not-reported";
    }
    if (token == "stop" || token == "end_turn" || token == "stop_sequence" ||
        token == "pause_turn" || token == "eos") {
        set_kind(SubqFinishReason::Stop);
        return "stop";
    }
    if (token == "length" || token == "max_tokens" || token == "max_output_tokens") {
        set_kind(SubqFinishReason::Length);
        return "length";
    }
    if (token == "content_filter" || token == "safety" || token == "recitation" ||
        token == "refusal" || token == "blocked" || token == "prohibited_content") {
        set_kind(SubqFinishReason::ContentFilter);
        return "content_filter";
    }
    if (token == "tool_calls" || token == "tool_use") {
        set_kind(SubqFinishReason::ToolCalls);
        return "tool_calls";
    }
    if (token == "function_call") {
        set_kind(SubqFinishReason::FunctionCall);
        return "function_call";
    }
    /* Unknown: keep a bounded, printable copy of the provider's own token so the
     * diagnosis names what arrived instead of silently looking like absence. */
    std::string bounded;
    for (const unsigned char c : raw) {
        if (bounded.size() >= 64) break;
        if (std::isprint(c)) bounded.push_back(static_cast<char>(c));
    }
    bounded = trim_ascii(bounded);
    set_kind(SubqFinishReason::Unknown);
    return "NODATA:finish-reason-unknown:" +
           (bounded.empty() ? std::string("unprintable") : bounded);
}

namespace {

/* One usage counter, only when the provider actually sent it. The first
 * spelling that is present wins, so an OpenAI-compatible body is never
 * overwritten by a dialect fallback. */
void read_usage_counter(const Json& usage, std::string_view key, uint32_t& dst,
                        bool& reported) {
    if (reported) return;
    uint32_t value = 0;
    if (!json_u32_present(usage, key, value)) return;
    dst      = value;
    reported = true;
}

void parse_usage_counters(const Json& root, SubqUsage& out) {
    const Json* usage = root.find("usage");
    if (usage == nullptr || usage->type != Json::Type::Object) {
        usage = root.find("usageMetadata"); /* Gemini */
    }
    if (usage == nullptr || usage->type != Json::Type::Object) {
        out.nodata = "NODATA:usage-not-reported";
        return;
    }

    /* Prompt-side spellings: OpenAI/SubQ, Anthropic, Gemini. */
    read_usage_counter(*usage, "prompt_tokens", out.prompt_tokens,
                       out.prompt_tokens_reported);
    read_usage_counter(*usage, "input_tokens", out.prompt_tokens,
                       out.prompt_tokens_reported);
    read_usage_counter(*usage, "promptTokenCount", out.prompt_tokens,
                       out.prompt_tokens_reported);

    /* Completion-side spellings. */
    read_usage_counter(*usage, "completion_tokens", out.completion_tokens,
                       out.completion_tokens_reported);
    read_usage_counter(*usage, "output_tokens", out.completion_tokens,
                       out.completion_tokens_reported);
    read_usage_counter(*usage, "candidatesTokenCount", out.completion_tokens,
                       out.completion_tokens_reported);

    /* Reasoning: top level, the OpenAI details object, or Gemini thoughts. */
    read_usage_counter(*usage, "reasoning_tokens", out.reasoning_tokens,
                       out.reasoning_tokens_reported);
    if (const Json* details = usage->find("completion_tokens_details");
        details != nullptr && details->type == Json::Type::Object) {
        read_usage_counter(*details, "reasoning_tokens", out.reasoning_tokens,
                           out.reasoning_tokens_reported);
    }
    read_usage_counter(*usage, "thoughtsTokenCount", out.reasoning_tokens,
                       out.reasoning_tokens_reported);

    /* Cached prompt tokens: top level, details object, or dialect fields. */
    read_usage_counter(*usage, "cached_tokens", out.cached_tokens,
                       out.cached_tokens_reported);
    if (const Json* details = usage->find("prompt_tokens_details");
        details != nullptr && details->type == Json::Type::Object) {
        read_usage_counter(*details, "cached_tokens", out.cached_tokens,
                           out.cached_tokens_reported);
    }
    read_usage_counter(*usage, "cache_read_input_tokens", out.cached_tokens,
                       out.cached_tokens_reported);
    read_usage_counter(*usage, "cachedContentTokenCount", out.cached_tokens,
                       out.cached_tokens_reported);

    read_usage_counter(*usage, "total_tokens", out.total_tokens,
                       out.total_tokens_reported);
    read_usage_counter(*usage, "totalTokenCount", out.total_tokens,
                       out.total_tokens_reported);

    if (!out.any_reported()) {
        out.nodata = "NODATA:usage-fields-not-reported";
    }
}

/* Incremental text/event-stream parser. It understands the fields that matter
 * here: `data` (multi-line, joined with '\n') and comment/keepalive lines
 * (':' prefix, ignored). A blank line dispatches the accumulated data payload;
 * a frame carrying no data dispatches nothing. An incomplete trailing frame at
 * end of stream is never dispatched (the caller types the truncation). */
class SseParser {
public:
    using FrameFn = std::function<bool(const std::string&)>;

    explicit SseParser(FrameFn on_frame) : on_frame_(std::move(on_frame)) {}

    /* Feeds bytes. Returns false only when the consumer aborted. */
    bool feed(std::string_view bytes) {
        buffer_.append(bytes);
        size_t pos = 0;
        while (pos < buffer_.size()) {
            const size_t nl = buffer_.find_first_of("\r\n", pos);
            if (nl == std::string::npos) break;
            /* A trailing CR may be the first half of a CRLF split across
             * feeds: wait for the next byte before deciding. */
            if (buffer_[nl] == '\r' && nl + 1 == buffer_.size()) break;
            const std::string line = buffer_.substr(pos, nl - pos);
            pos = (buffer_[nl] == '\r' && buffer_[nl + 1] == '\n') ? nl + 2 : nl + 1;
            if (!process_line(line)) {
                buffer_.erase(0, pos);
                return false;
            }
        }
        buffer_.erase(0, pos);
        return true;
    }

private:
    bool process_line(const std::string& line) {
        if (line.empty()) {
            if (!has_data_) return true;
            std::string payload = std::move(data_);
            data_.clear();
            has_data_ = false;
            return on_frame_(payload);
        }
        if (line.front() == ':') return true; /* comment / keepalive */
        const size_t colon = line.find(':');
        const std::string field =
            (colon == std::string::npos) ? line : line.substr(0, colon);
        std::string value =
            (colon == std::string::npos) ? std::string() : line.substr(colon + 1);
        if (!value.empty() && value.front() == ' ') value.erase(0, 1);
        if (field != "data") return true; /* event/id/retry/unknown: ignored */
        if (has_data_) data_.push_back('\n');
        data_ += value;
        has_data_ = true;
        return true;
    }

    FrameFn     on_frame_;
    std::string buffer_;
    std::string data_;
    bool        has_data_ = false;
};

/* Maps an in-stream provider error event to a typed status. The provider's
 * own code is preserved by the caller; this only classifies it. */
SubqStatus status_for_provider_error(std::string_view code, std::string_view message) {
    const std::string text =
        to_lower_ascii(std::string(code) + " " + std::string(message));
    if (lease_expiry_token(text)) return SubqStatus::ELeaseExpired;
    if (text.find("rate") != std::string::npos ||
        text.find("429") != std::string::npos ||
        text.find("too many") != std::string::npos) {
        return SubqStatus::ERateLimited;
    }
    if (text.find("quota") != std::string::npos ||
        text.find("budget") != std::string::npos ||
        text.find("402") != std::string::npos) {
        return SubqStatus::EBudget;
    }
    return SubqStatus::EHttp;
}

} // namespace

SubqChatResult parse_chat_response(std::string_view body, int http_status) {
    SubqChatResult result;
    result.http_status = http_status;
    result.response_sha256 = cyber::core::sha256_hex(body);
    Json root;
    JsonParser parser(body);
    if (!parser.parse(root) || root.type != Json::Type::Object) {
        result.status = SubqStatus::EProtocol;
        result.error_code = "invalid_response_json";
        result.error_message = "response body is not a JSON object";
        return result;
    }

    const Json* error = root.find("error");
    if (http_status >= 400 || (error != nullptr && error->type == Json::Type::Object)) {
        result.status = status_for_http(http_status);
        if (result.status == SubqStatus::OK) result.status = SubqStatus::EHttp;
        std::string code = json_string(*error, "code");
        if (code.empty()) code = json_string(*error, "type");
        if (code.empty()) code = "http_" + std::to_string(http_status);
        result.error_code = std::move(code);
        result.error_message = json_string(*error, "message",
                                           "HTTP " + std::to_string(http_status));
        return result;
    }

    result.model = json_string(root, "model");
    const Json* choices = root.find("choices");
    if (choices == nullptr || choices->type != Json::Type::Array || choices->arr.empty()) {
        result.status = SubqStatus::EProtocol;
        result.error_code = "missing_choices";
        result.error_message = "response has no choices[0]";
        return result;
    }
    const Json& choice = choices->arr.front();
    std::string raw_finish;
    if (const Json* finish = choice.find("finish_reason");
        finish != nullptr && finish->type == Json::Type::String) {
        raw_finish = finish->str;
    }
    if (raw_finish.empty()) {
        if (const Json* finish = choice.find("finishReason"); /* Gemini */
            finish != nullptr && finish->type == Json::Type::String) {
            raw_finish = finish->str;
        }
    }
    if (raw_finish.empty()) {
        if (const Json* finish = root.find("stop_reason"); /* Anthropic */
            finish != nullptr && finish->type == Json::Type::String) {
            raw_finish = finish->str;
        }
    }
    result.finish_reason = normalize_finish_reason(raw_finish, &result.finish_kind);
    const Json* message = choice.find("message");
    if (message != nullptr) {
        result.content = json_string(*message, "content");
        result.reasoning = json_string(*message, "reasoning");
        if (result.reasoning.empty()) result.reasoning = json_string(*message, "reasoning_content");
    }
    split_inline_reasoning(&result);

    parse_usage_counters(root, result.usage);
    return result;
}

/* ===================== Prefix reuse (R40 U3) =========================== */

PromptPrefixCache::PromptPrefixCache(size_t max_entries, size_t max_prefix_bytes)
    : max_entries_(max_entries), max_prefix_bytes_(max_prefix_bytes) {}

std::string PromptPrefixCache::key_for(std::string_view model, std::string_view prefix) {
    std::string material(model);
    material.push_back('\x1f');
    material.append(prefix);
    return cyber::core::sha256_hex(material);
}

PrefixPlan PromptPrefixCache::plan(std::string_view model, std::string_view prefix,
                                   uint64_t suffix_bytes) {
    PrefixPlan out;
    out.key = key_for(model, prefix);
    out.suffix_bytes = suffix_bytes;
    out.full_bytes = static_cast<uint64_t>(prefix.size()) + suffix_bytes;
    ++stats_.requests;

    /* Not cacheable: empty prefix, zero capacity, or over the per-entry bound. */
    if (prefix.empty() || max_entries_ == 0 || max_prefix_bytes_ == 0 ||
        prefix.size() > max_prefix_bytes_) {
        ++stats_.misses;
        return out;
    }

    for (auto& entry : entries_) {
        if (entry.key == out.key) {
            out.hit = true;
            out.prefix_bytes = std::min<uint64_t>(entry.prefix_bytes,
                                                 static_cast<uint64_t>(prefix.size()));
            entry.last_used = ++tick_;
            ++stats_.hits;
            stats_.bytes_reused += out.prefix_bytes;
            return out;
        }
    }

    ++stats_.misses;
    entries_.push_back(Entry{out.key, static_cast<uint64_t>(prefix.size()), ++tick_});
    while (entries_.size() > max_entries_) {
        size_t lru = 0;
        for (size_t i = 1; i < entries_.size(); ++i) {
            if (entries_[i].last_used < entries_[lru].last_used) lru = i;
        }
        entries_.erase(entries_.begin() + static_cast<std::ptrdiff_t>(lru));
        ++stats_.evictions;
    }
    return out;
}

void PromptPrefixCache::clear() {
    entries_.clear();
    tick_ = 0;
}

PrefixRequestPlan plan_prefix_request(const SubqConfig& cfg,
                                      const std::vector<SubqMessage>& messages,
                                      const SubqChatOptions& options,
                                      PromptPrefixCache& cache) {
    PrefixRequestPlan out;
    const SubqChatOptions governed = govern_chat_options(cfg, options);
    out.full_body = build_chat_request_json(cfg, messages, governed);

    std::vector<SubqMessage> suffix;
    if (!messages.empty()) suffix.push_back(messages.back());
    out.suffix_body = build_chat_request_json(cfg, suffix, governed);

    const size_t prefix_count = messages.size() > 1 ? messages.size() - 1 : 0;
    const std::string prefix = join_prefix(messages, prefix_count);
    out.plan = cache.plan(cfg.model, prefix, out.suffix_body.size());
    out.elision_supported = cfg.enable_prefix_elision && out.plan.hit;
    return out;
}

/* ===================== Output contract (R40 U5/U6) ===================== */

const char* extract_status_name(ExtractStatus status) noexcept {
    switch (status) {
        case ExtractStatus::OK:              return "OK";
        case ExtractStatus::NoBlock:         return "NoBlock";
        case ExtractStatus::MultipleBlocks:  return "MultipleBlocks";
        case ExtractStatus::EmptyBlock:      return "EmptyBlock";
        case ExtractStatus::UnbalancedFence: return "UnbalancedFence";
        case ExtractStatus::ProseAroundBlock:return "ProseAroundBlock";
        case ExtractStatus::WrongLanguage:   return "WrongLanguage";
        case ExtractStatus::InvalidJson:     return "InvalidJson";
        case ExtractStatus::SchemaMismatch:  return "SchemaMismatch";
    }
    return "NoBlock";
}

ExtractResult extract_single_cpp_block(std::string_view text,
                                       const ExtractOptions& options) {
    ExtractResult r;
    if (trim_ascii(text).empty()) {
        r.status = ExtractStatus::NoBlock;
        r.reason = "empty-output";
        return r;
    }
    const FenceInfo fence = scan_first_fence(text);
    if (!fence.found) {
        r.status = ExtractStatus::NoBlock;
        r.reason = "no-fenced-block";
        return r;
    }
    if (!fence.balanced) {
        r.status = ExtractStatus::UnbalancedFence;
        r.reason = "unterminated-fence";
        return r;
    }
    if (!trim_ascii(text.substr(0, fence.open)).empty()) {
        r.status = ExtractStatus::ProseAroundBlock;
        r.reason = "prose-before-block";
        return r;
    }
    if (text.find("```", fence.after) != std::string_view::npos) {
        r.status = ExtractStatus::MultipleBlocks;
        r.reason = "multiple-fenced-blocks";
        return r;
    }
    if (!trim_ascii(text.substr(fence.after)).empty()) {
        if (!options.allow_trailing_prose_repair) {
            r.status = ExtractStatus::ProseAroundBlock;
            r.reason = "prose-after-block";
            return r;
        }
        r.repaired = true;
        r.repair = "stripped-trailing-prose";
    }
    if (fence.language != "cpp" && fence.language != "c++") {
        r.status = ExtractStatus::WrongLanguage;
        r.reason = fence.language.empty() ? "missing-language-tag"
                                          : "unsupported-language:" + fence.language;
        return r;
    }
    if (trim_ascii(fence.body).empty()) {
        r.status = ExtractStatus::EmptyBlock;
        r.reason = "empty-code-block";
        return r;
    }
    r.status = ExtractStatus::OK;
    r.reason = "ok";
    r.body = fence.body;
    return r;
}

ExtractResult extract_single_json_object(std::string_view text,
                                         const std::vector<std::string>& required_keys,
                                         const ExtractOptions& options) {
    ExtractResult r;
    std::string candidate;
    const bool has_fence = text.find("```") != std::string_view::npos;

    if (has_fence) {
        const FenceInfo fence = scan_first_fence(text);
        if (!fence.found) {
            r.status = ExtractStatus::NoBlock;
            r.reason = "no-fenced-block";
            return r;
        }
        if (!fence.balanced) {
            r.status = ExtractStatus::UnbalancedFence;
            r.reason = "unterminated-fence";
            return r;
        }
        if (!trim_ascii(text.substr(0, fence.open)).empty()) {
            r.status = ExtractStatus::ProseAroundBlock;
            r.reason = "prose-before-block";
            return r;
        }
        if (text.find("```", fence.after) != std::string_view::npos) {
            r.status = ExtractStatus::MultipleBlocks;
            r.reason = "multiple-fenced-blocks";
            return r;
        }
        if (!trim_ascii(text.substr(fence.after)).empty()) {
            if (!options.allow_trailing_prose_repair) {
                r.status = ExtractStatus::ProseAroundBlock;
                r.reason = "prose-after-block";
                return r;
            }
            r.repaired = true;
            r.repair = "stripped-trailing-prose";
        }
        if (!fence.language.empty() && fence.language != "json") {
            r.status = ExtractStatus::WrongLanguage;
            r.reason = "unsupported-language:" + fence.language;
            return r;
        }
        candidate = fence.body;
    } else {
        const std::string trimmed = trim_ascii(text);
        if (trimmed.empty()) {
            r.status = ExtractStatus::NoBlock;
            r.reason = "empty-output";
            return r;
        }
        const size_t first = trimmed.find_first_not_of(" \t\r\n");
        if (first == std::string::npos || trimmed[first] != '{') {
            Json probe;
            JsonParser probe_parser(trimmed);
            if (probe_parser.parse(probe)) {
                r.status = ExtractStatus::SchemaMismatch;
                r.reason = "not-a-json-object";
            } else {
                r.status = ExtractStatus::ProseAroundBlock;
                r.reason = "prose-not-json-object";
            }
            return r;
        }
        const size_t end = matching_brace_end(trimmed, first);
        if (end == std::string::npos) {
            r.status = ExtractStatus::InvalidJson;
            r.reason = "unbalanced-object";
            return r;
        }
        if (!trim_ascii(trimmed.substr(end)).empty()) {
            if (!options.allow_trailing_prose_repair) {
                r.status = ExtractStatus::ProseAroundBlock;
                r.reason = "prose-after-object";
                return r;
            }
            r.repaired = true;
            r.repair = "stripped-trailing-prose";
        }
        candidate = trimmed.substr(first, end - first);
    }

    if (trim_ascii(candidate).empty()) {
        r.status = ExtractStatus::EmptyBlock;
        r.reason = "empty-json-block";
        return r;
    }
    Json root;
    JsonParser parser(candidate);
    if (!parser.parse(root)) {
        r.status = ExtractStatus::InvalidJson;
        r.reason = "invalid-json";
        return r;
    }
    if (root.type != Json::Type::Object) {
        r.status = ExtractStatus::SchemaMismatch;
        r.reason = "not-a-json-object";
        return r;
    }
    for (const auto& key : required_keys) {
        const Json* value = root.find(key);
        if (value == nullptr) {
            r.status = ExtractStatus::SchemaMismatch;
            r.reason = "missing-key:" + key;
            return r;
        }
        if (value->type == Json::Type::Null) {
            r.status = ExtractStatus::SchemaMismatch;
            r.reason = "null-key:" + key;
            return r;
        }
    }
    r.status = ExtractStatus::OK;
    r.reason = "ok";
    r.body = candidate;
    return r;
}

/* ===================== SubQ answer recovery policy ===================== */

namespace {

bool is_cpp_fence_info(std::string_view info) {
    const std::string trimmed = trim_ascii(info);
    if (trimmed.empty()) return true;
    std::string lang = trimmed;
    const size_t sp = lang.find_first_of(" \t");
    if (sp != std::string::npos) lang.resize(sp);
    return lang == "cpp" || lang == "c++" || lang == "cc" || lang == "cxx";
}

/* The LAST complete fenced block in text (an unbalanced trailing fence never
 * discards an earlier complete block). Empty bodies are reported as found. */
std::string last_complete_fenced_block(std::string_view text, bool& found) {
    found = false;
    std::string out;
    size_t pos = 0;
    while (true) {
        const size_t open = text.find("```", pos);
        if (open == std::string_view::npos) break;
        const size_t nl = text.find('\n', open + 3);
        if (nl == std::string_view::npos) break;
        const size_t close = text.find("```", nl + 1);
        if (close == std::string_view::npos) break;
        if (is_cpp_fence_info(text.substr(open + 3, nl - (open + 3)))) {
            found = true;
            out = std::string(text.substr(nl + 1, close - (nl + 1)));
        }
        pos = close + 3;
    }
    return out;
}

/* Body of the first fence (closed or unterminated); the whole text when no
 * fence exists. A fence tagged with a non-C++ language yields nothing: a JSON
 * or prose block must never be mistaken for a code body. Used only for the
 * raw-content fallback. */
std::string fence_body_or_raw(std::string_view text) {
    const size_t open = text.find("```");
    if (open == std::string_view::npos) return std::string(text);
    const size_t nl = text.find('\n', open + 3);
    if (nl == std::string_view::npos) return std::string(text);
    if (!is_cpp_fence_info(text.substr(open + 3, nl - (open + 3)))) return {};
    const size_t close = text.find("```", nl + 1);
    if (close == std::string_view::npos) return std::string(text.substr(nl + 1));
    return std::string(text.substr(nl + 1, close - (nl + 1)));
}

/* A conservative "this is code, not prose" test: a statement terminator at the
 * end of a line, a brace pair, or a preprocessor directive. Prose alone never
 * satisfies it, so a reasoning-only answer can never become a candidate. */
bool looks_like_cpp_fragment(std::string_view text) {
    const std::string t = trim_ascii(text);
    if (t.empty()) return false;
    bool braces = t.find('{') != std::string::npos && t.find('}') != std::string::npos;
    bool directive = false;
    bool statement = false;
    size_t pos = 0;
    while (pos <= t.size()) {
        size_t end = t.find('\n', pos);
        if (end == std::string::npos) end = t.size();
        const std::string line =
            trim_ascii(std::string_view(t).substr(pos, end - pos));
        if (!line.empty()) {
            if (line.front() == '#') directive = true;
            if (line.back() == ';' || line.back() == '}') statement = true;
        }
        if (end == t.size()) break;
        pos = end + 1;
    }
    return braces || directive || statement;
}

} // namespace

const char* subq_recovery_source_name(SubqRecoverySource source) noexcept {
    switch (source) {
        case SubqRecoverySource::ContentFence:   return "content";
        case SubqRecoverySource::ReasoningFence: return "reasoning";
        case SubqRecoverySource::ContentRaw:     return "unfenced";
        case SubqRecoverySource::None:           break;
    }
    return "none";
}

const char* subq_retry_kind_name(SubqRetryKind kind) noexcept {
    switch (kind) {
        case SubqRetryKind::CodeOnly: return "code-only";
        case SubqRetryKind::Shorter:  return "shorter";
        case SubqRetryKind::None:     break;
    }
    return "none";
}

std::string subq_retry_instruction(SubqRetryKind kind) {
    switch (kind) {
        case SubqRetryKind::CodeOnly:
            return "Your previous answer contained reasoning or prose but no C++ code. "
                   "Output ONLY one ```cpp fenced block containing the complete replacement "
                   "code. No prose, no explanation.";
        case SubqRetryKind::Shorter:
            return "Your previous answer was cut off at the output token limit. Return a "
                   "SHORTER but COMPLETE ```cpp fenced block: close every brace, string and "
                   "comment. No prose.";
        case SubqRetryKind::None:
            break;
    }
    return {};
}

SubqRecoveryPlan plan_subq_recovery(const SubqChatResult& result, bool already_retried) {
    SubqRecoveryPlan out;

    bool found = false;
    std::string body = last_complete_fenced_block(result.content, found);
    const bool had_fence = found;
    if (found && !trim_ascii(body).empty()) {
        out.code   = std::move(body);
        out.source = SubqRecoverySource::ContentFence;
        out.reason = "ok";
        return out;
    }

    body = last_complete_fenced_block(result.reasoning, found);
    if (found && !trim_ascii(body).empty()) {
        out.code   = std::move(body);
        out.source = SubqRecoverySource::ReasoningFence;
        out.reason = "ok";
        return out;
    }

    /* A length-truncated answer is not trusted as an unfenced body: it is
     * exactly the shape that produced unterminated literals downstream. Ask
     * once for a shorter complete function. */
    if (result.finish_reason == "length") {
        if (!already_retried) {
            out.retry  = SubqRetryKind::Shorter;
            out.reason = "NODATA:subq-length";
        } else {
            out.reason = "NODATA:subq-length-after-retry";
        }
        return out;
    }

    const std::string raw = fence_body_or_raw(result.content);
    if (looks_like_cpp_fragment(raw)) {
        out.code   = trim_ascii(raw);
        out.source = SubqRecoverySource::ContentRaw;
        out.reason = (raw.size() == result.content.size()) ? "unfenced-body"
                                                           : "unterminated-fence-body";
        return out;
    }

    if (had_fence) {
        out.reason = "NODATA:subq-empty-fenced-block";
    } else if (trim_ascii(result.content).empty()) {
        out.reason = trim_ascii(result.reasoning).empty() ? "NODATA:subq-empty-response"
                                                         : "NODATA:subq-reasoning-only";
    } else {
        out.reason = "NODATA:subq-no-code";
    }
    if (!already_retried) {
        out.retry = SubqRetryKind::CodeOnly;
    } else {
        out.reason += ":after-retry";
    }
    return out;
}

/* ------------------------------------------------------- Snap decision --- */

namespace {

constexpr double kDecisionEpsilon = 1e-12;

double clamp_unit(double value) {
    if (!(value >= 0.0)) return 0.0; /* also NaN */
    if (value > 1.0) return 1.0;
    return value;
}

DecisionResult decision_error(SubqStatus status, std::string code) {
    DecisionResult out;
    out.verdict = DecisionVerdict::Escalate;
    out.probability = 0.0;
    out.confidence = 0.0;
    out.escalated = true;
    out.reason = "NODATA:" + code;
    out.status = status;
    out.error_code = std::move(code);
    return out;
}

} // namespace

const char* decision_verdict_name(DecisionVerdict verdict) noexcept {
    switch (verdict) {
        case DecisionVerdict::Yes: return "yes";
        case DecisionVerdict::No: return "no";
        case DecisionVerdict::Escalate: return "escalate";
    }
    return "escalate";
}

std::string_view snap_decision_system_prompt() noexcept {
    return "You answer exactly one narrow judgment. Reply with ONE JSON object and "
           "nothing else: {\"probability\": p} where p is a number in [0,1] for the "
           "proposition being true. Optionally add \"confidence\": c in [0,1]. "
           "Do not explain.";
}

DecisionResult gate_decision(double probability, double confidence,
                             const DecisionOptions& options) {
    if (!std::isfinite(probability) || probability < kDecisionProbabilityMin ||
        probability > kDecisionProbabilityMax) {
        return decision_error(SubqStatus::EProtocol, "probability_out_of_range");
    }
    const double half_width =
        std::min(std::max(options.ambiguity_half_width, 0.0), 0.5);
    const double floor = clamp_unit(options.confidence_floor);

    const double margin = std::fabs(probability - 0.5) * 2.0; /* [0,1] */
    /* A confidence outside [0,1] (or non-finite) is zero, never certainty. */
    double reported = confidence;
    if (!std::isfinite(reported) || reported < 0.0 || reported > 1.0) reported = 0.0;
    /* The model's self-report can lower confidence, never raise it above the
     * probability margin actually observed. */
    const double effective = std::min(margin, reported);

    const bool ambiguous =
        std::fabs(probability - 0.5) <= half_width + kDecisionEpsilon;
    const bool low_confidence = effective < floor - kDecisionEpsilon;

    DecisionResult out;
    out.probability = probability;
    out.confidence = effective;
    out.escalated = ambiguous || low_confidence;
    if (out.escalated) {
        out.verdict = DecisionVerdict::Escalate;
        out.reason = ambiguous ? "ambiguous-near-half" : "low-confidence";
    } else {
        out.verdict = probability > 0.5 ? DecisionVerdict::Yes : DecisionVerdict::No;
        out.reason = "high-confidence";
    }
    return out;
}

DecisionResult parse_decision_answer(std::string_view answer,
                                     const DecisionOptions& options) {
    const ExtractResult extracted = extract_single_json_object(answer);
    if (!extracted.ok()) {
        return decision_error(
            SubqStatus::EProtocol,
            extracted.reason.empty()
                ? std::string("invalid_decision_json")
                : "invalid_decision_json:" + extracted.reason);
    }
    Json root;
    JsonParser parser(extracted.body);
    if (!parser.parse(root) || root.type != Json::Type::Object) {
        return decision_error(SubqStatus::EProtocol, "invalid_decision_json");
    }
    const Json* probability = root.find("probability");
    if (probability == nullptr) {
        return decision_error(SubqStatus::EProtocol, "missing_probability");
    }
    if (probability->type != Json::Type::Number) {
        return decision_error(SubqStatus::EProtocol, "probability_not_a_number");
    }
    if (!std::isfinite(probability->number) || probability->number < 0.0 ||
        probability->number > 1.0) {
        return decision_error(SubqStatus::EProtocol, "probability_out_of_range");
    }
    /* Absent confidence falls back to the observed margin; a present but
     * malformed one is a typed error, never silently ignored. */
    double confidence = std::fabs(probability->number - 0.5) * 2.0;
    const Json* reported = root.find("confidence");
    if (reported != nullptr && reported->type != Json::Type::Null) {
        if (reported->type != Json::Type::Number || !std::isfinite(reported->number) ||
            reported->number < 0.0 || reported->number > 1.0) {
            return decision_error(SubqStatus::EProtocol, "invalid_confidence");
        }
        confidence = reported->number;
    }
    return gate_decision(probability->number, confidence, options);
}

/* ------------------------------------------------------------ config --- */

SubqConfig load_subq_config(const std::string& toml_path) {
    SubqConfig cfg;
    std::ifstream file(toml_path);
    if (!file.is_open()) return cfg;

    std::string raw_line;
    while (std::getline(file, raw_line)) {
        const std::string line = trim_ascii(strip_toml_comment(raw_line));
        if (line.empty() || line.front() == '[') continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = trim_ascii(line.substr(0, eq));
        const std::string value = trim_ascii(line.substr(eq + 1));

        auto parse_u32 = [&](uint32_t& dst) {
            try {
                const unsigned long parsed = std::stoul(value);
                dst = static_cast<uint32_t>(parsed);
            } catch (...) {
            }
        };
        auto parse_bool = [&](bool& dst) {
            const std::string v = to_lower_ascii(unquote_toml(value));
            if (v == "true") dst = true;
            else if (v == "false") dst = false;
        };
        auto parse_int = [&](int& dst) {
            try {
                dst = std::stoi(value);
            } catch (...) {
            }
        };
        auto parse_size = [&](size_t& dst) {
            try {
                dst = static_cast<size_t>(std::stoull(value));
            } catch (...) {
            }
        };

        if (key == "base_url") cfg.base_url = unquote_toml(value);
        else if (key == "api_key_env") cfg.api_key_env = unquote_toml(value);
        else if (key == "model") cfg.model = unquote_toml(value);
        else if (key == "snap_model") cfg.snap_model = unquote_toml(value);
        else if (key == "connect_timeout_ms") parse_u32(cfg.connect_timeout_ms);
        else if (key == "read_timeout_ms") parse_u32(cfg.read_timeout_ms);
        else if (key == "allowed_hosts") cfg.allowed_hosts = parse_toml_string_array(value);
        else if (key == "allow_network") parse_bool(cfg.allow_network);
        else if (key == "max_output_tokens") parse_int(cfg.max_output_tokens);
        else if (key == "model_max_output_tokens") {
            try {
                cfg.model_max_output_tokens = std::stoull(value);
            } catch (...) {
            }
        }
        else if (key == "stop_sequences") cfg.stop_sequences = parse_toml_string_array(value);
        else if (key == "enable_prefix_elision") parse_bool(cfg.enable_prefix_elision);
        else if (key == "prefix_cache_entries") parse_size(cfg.prefix_cache_entries);
        else if (key == "prefix_cache_max_bytes") parse_size(cfg.prefix_cache_max_bytes);
        else if (key == "context_window_tokens") {
            try {
                cfg.context_window_override_tokens = std::stoull(value);
            } catch (...) {
            }
        }
    }
    return cfg;
}

/* ------------------------------------------------------------ client --- */

SubqClient::SubqClient(SubqConfig cfg)
    : cfg_(std::move(cfg)),
      prefix_cache_(cfg_.prefix_cache_entries, cfg_.prefix_cache_max_bytes) {
    /* Operator override for the per-read bound (see the header): the env
     * value wins when it is a positive decimal ms, otherwise the configured
     * value is kept untouched. Never widens silently on garbage. */
    if (const char* raw = std::getenv("CYBER_SUBQ_READ_TIMEOUT_MS");
        raw != nullptr && raw[0] != '\0') {
        char* end = nullptr;
        errno = 0;
        const unsigned long value = std::strtoul(raw, &end, 10);
        if (errno == 0 && end != raw && *end == '\0' && value > 0 &&
            value <= static_cast<unsigned long>(UINT32_MAX)) {
            cfg_.read_timeout_ms = static_cast<uint32_t>(value);
        }
    }
}

ProviderContextSpec SubqClient::context_spec() const {
    const ContextWindowResolution res =
        provider_context_window(ContextProviderKind::Subq, 0, cfg_.model);
    ProviderContextSpec spec = res.spec;
    if (cfg_.context_window_override_tokens > 0) {
        spec.window_tokens = cfg_.context_window_override_tokens;
        /* The SubQ row carries a 32k reasoning/format reserve sized for the
         * 4M Savant window. An openai_compatible local engine served through
         * this transport can declare a small loaded window (e.g. 16384);
         * keeping the 32k reserve would drive the assembly budget to 0 and
         * refuse every prompt. Scale the reserve for windows at or below the
         * SubQ reserve; larger overrides keep the documented SubQ reserve. */
        if (spec.window_tokens <= spec.reserve_tokens) {
            const uint64_t scaled =
                std::clamp<uint64_t>(spec.window_tokens / 8u, 1024u,
                                     spec.reserve_tokens);
            spec.reserve_tokens = scaled;
        }
        spec.source = "config";
        /* An override is not an operator statement about the model. */
        spec.window_operator_provided = false;
    }
    return spec;
}

uint64_t SubqClient::context_budget_tokens() const {
    return context_spec().budget_tokens();
}

ContextAssembly SubqClient::assemble_context(std::vector<ContextMessage> messages) const {
    ContextBudget budget(context_budget_tokens());
    return budget.assemble(std::move(messages));
}

SubqStatus SubqClient::probe_models(std::vector<std::string>* ids) {
    const CallOutcome outcome = perform_call(cfg_, "GET", "/models", "");
    if (outcome.status != SubqStatus::OK) return outcome.status;
    if (outcome.http_status >= 400) return status_for_http(outcome.http_status);

    Json root;
    JsonParser parser(outcome.body);
    if (!parser.parse(root)) return SubqStatus::EProtocol;
    const Json* data = root.find("data");
    if (data == nullptr || data->type != Json::Type::Array) return SubqStatus::EProtocol;
    if (ids != nullptr) {
        ids->clear();
        for (const auto& entry : data->arr) {
            const std::string id = json_string(entry, "id");
            if (!id.empty()) ids->push_back(id);
        }
    }
    return SubqStatus::OK;
}

SubqChatResult SubqClient::chat_completion(const std::vector<SubqMessage>& messages,
                                           const SubqChatOptions&         options) {
    return chat_completion_impl(cfg_.model, messages, options);
}

SubqChatResult SubqClient::chat_completion_impl(const std::string&            model,
                                                const std::vector<SubqMessage>& messages,
                                                const SubqChatOptions&         options) {
    SubqChatResult result;
    result.hns_id = cyber::core::generate_hns_id();

    /* The request is built for `model` (the Snap path passes snap_model)
     * without mutating the client's configured primary model. */
    SubqConfig call_cfg = cfg_;
    call_cfg.model = model;

    const SubqChatOptions governed = govern_chat_options(call_cfg, options);
    std::string code;
    std::string message;
    const SubqStatus valid = validate_chat_options(governed, &code, &message);
    if (valid != SubqStatus::OK) {
        result.status = valid;
        result.error_code = std::move(code);
        result.error_message = std::move(message);
        return result;
    }
    const SubqStatus model_valid = validate_model_chat_options(model, governed, &code, &message);
    if (model_valid != SubqStatus::OK) {
        result.status = model_valid;
        result.error_code = std::move(code);
        result.error_message = std::move(message);
        return result;
    }

    /* Assemble under THIS provider's window before serializing. The SubQ
     * window is large, but it is a ceiling: selection stays staged and a
     * pinned-overflow is a typed refusal, never a silent truncation. */
    const ContextAssembly assembly = assemble_context(subq_context_messages(messages));
    if (!assembly.ok()) {
        result.status = SubqStatus::EContext;
        result.error_code = assembly.accounting.nodata_reason;
        result.error_message = "context assembly refused: " + assembly.accounting.nodata_reason +
                               " pinned=" + std::to_string(assembly.accounting.pinned_tokens) +
                               " budget=" + std::to_string(context_budget_tokens());
        return result;
    }
    const std::vector<SubqMessage> effective = subq_messages_from_context(assembly.messages);

    const std::string body = build_chat_request_json(call_cfg, effective, governed);
    const size_t prefix_count = effective.size() > 1 ? effective.size() - 1 : 0;
    const std::string prefix = join_prefix(effective, prefix_count);
    std::vector<SubqMessage> suffix;
    if (!effective.empty()) suffix.push_back(effective.back());
    const std::string suffix_body = build_chat_request_json(call_cfg, suffix, governed);
    const PrefixPlan plan = prefix_cache_.plan(model, prefix, suffix_body.size());
    result.prefix_cache_hit = plan.hit;
    result.prefix_bytes_reused = plan.prefix_bytes;
    result.request_bytes = body.size();

    const CallOutcome outcome =
        perform_call(cfg_, "POST", "/chat/completions", body);
    result.status = outcome.status;
    result.http_status = outcome.http_status;
    result.response_sha256 = outcome.response_sha256;
    result.tls_cert_sha256 = outcome.tls_cert_sha256;
    result.error_code = outcome.error_code;
    result.error_message = outcome.error_message;
    result.http_attempts = outcome.attempts;
    result.retry_delays_ms = outcome.retry_delays_ms;

    if (outcome.status == SubqStatus::OK && outcome.http_status > 0) {
        SubqChatResult parsed = parse_chat_response(outcome.body, outcome.http_status);
        parsed.hns_id = result.hns_id;
        parsed.tls_cert_sha256 = result.tls_cert_sha256;
        parsed.prefix_cache_hit = result.prefix_cache_hit;
        parsed.prefix_bytes_reused = result.prefix_bytes_reused;
        parsed.request_bytes = result.request_bytes;
        parsed.http_attempts = result.http_attempts;
        parsed.retry_delays_ms = result.retry_delays_ms;
        const std::string api_key = api_key_from_env(cfg_);
        parsed.error_code = redact_secret(parsed.error_code, api_key);
        parsed.error_message = redact_secret(parsed.error_message, api_key);
        return parsed;
    }
    return result;
}

DecisionResult SubqClient::decide(std::string_view question,
                                  const DecisionOptions& options) {
    const std::string prompt = trim_ascii(question);
    if (prompt.empty()) {
        return decision_error(SubqStatus::EProtocol, "empty_question");
    }
    std::vector<SubqMessage> messages;
    messages.push_back(SubqMessage{"system", std::string(snap_decision_system_prompt())});
    messages.push_back(SubqMessage{"user", prompt});

    SubqChatOptions chat;
    chat.reasoning_effort.clear(); /* Snap is a decision model, not Savant. */
    chat.max_tokens = 256;         /* a narrow judgment is short */

    const SubqChatResult reply = chat_completion_impl(cfg_.snap_model, messages, chat);
    if (reply.status != SubqStatus::OK) {
        DecisionResult out;
        out.status = reply.status;
        out.error_code = reply.error_code.empty() ? "snap_call_failed" : reply.error_code;
        out.reason = "NODATA:snap-" + std::string(subq_status_name(reply.status));
        out.escalated = true;
        return out;
    }
    return parse_decision_answer(reply.content, options);
}

std::vector<DecisionResult> SubqClient::decide_batch(
    const std::vector<std::string>& questions, const DecisionOptions& options) {
    std::vector<DecisionResult> out;
    out.reserve(questions.size());
    /* ONE judgment per call: each question gets its own provider answer, in
     * order, so an escalated member never contaminates its neighbours. */
    for (const std::string& question : questions) {
        out.push_back(decide(question, options));
    }
    return out;
}

SubqChatResult SubqClient::chat_stream(const std::vector<SubqMessage>& messages,
                                       const SubqChatOptions&         options,
                                       const SubqStreamCallback&      on_event) {
    SubqChatResult result;
    result.hns_id = cyber::core::generate_hns_id();

    const SubqChatOptions governed = govern_chat_options(cfg_, options);
    std::string code;
    std::string message;
    const SubqStatus valid = validate_chat_options(governed, &code, &message);
    if (valid != SubqStatus::OK) {
        result.status = valid;
        result.error_code = std::move(code);
        result.error_message = std::move(message);
        return result;
    }
    const SubqStatus model_valid =
        validate_model_chat_options(cfg_.model, governed, &code, &message);
    if (model_valid != SubqStatus::OK) {
        result.status = model_valid;
        result.error_code = std::move(code);
        result.error_message = std::move(message);
        return result;
    }

    const ContextAssembly assembly = assemble_context(subq_context_messages(messages));
    if (!assembly.ok()) {
        result.status = SubqStatus::EContext;
        result.error_code = assembly.accounting.nodata_reason;
        result.error_message = "context assembly refused: " + assembly.accounting.nodata_reason +
                               " pinned=" + std::to_string(assembly.accounting.pinned_tokens) +
                               " budget=" + std::to_string(context_budget_tokens());
        return result;
    }
    const std::vector<SubqMessage> effective = subq_messages_from_context(assembly.messages);

    /* The one place "stream":true is serialized. */
    const std::string body = build_chat_request_json(cfg_, effective, governed, true);
    const size_t prefix_count = effective.size() > 1 ? effective.size() - 1 : 0;
    const std::string prefix = join_prefix(effective, prefix_count);
    std::vector<SubqMessage> suffix;
    if (!effective.empty()) suffix.push_back(effective.back());
    const std::string suffix_body = build_chat_request_json(cfg_, suffix, governed, true);
    const PrefixPlan plan = prefix_cache_.plan(cfg_.model, prefix, suffix_body.size());
    result.prefix_cache_hit = plan.hit;
    result.prefix_bytes_reused = plan.prefix_bytes;
    result.request_bytes = body.size();

    const std::string api_key = api_key_from_env(cfg_);

    std::string received; /* every byte actually delivered to the parser */
    bool done_seen = false;
    bool failed = false;
    bool aborted = false;
    SubqStatus fail_status = SubqStatus::OK;
    std::string fail_code;
    std::string fail_message;
    std::string abort_code = "stream_aborted";
    std::string abort_message;
    uint32_t events = 0;

    auto invoke = [&](const SubqStreamEvent& event) -> bool {
        if (!on_event) return true;
        try {
            return on_event(event);
        } catch (const std::exception& e) {
            abort_code = "callback_exception";
            abort_message = redact_secret(e.what(), api_key);
            return false;
        } catch (...) {
            abort_code = "callback_exception";
            abort_message = "stream callback threw an unknown exception";
            return false;
        }
    };

    SseParser parser([&](const std::string& data) -> bool {
        if (done_seen) return true; /* nothing after the sentinel is dispatched */
        SubqStreamEvent event;
        event.data = data;
        if (data == "[DONE]") {
            done_seen = true;
            event.done = true;
            if (!invoke(event)) {
                aborted = true;
                return false;
            }
            return true;
        }
        Json root;
        JsonParser json(data);
        if (!json.parse(root) || root.type != Json::Type::Object) {
            failed = true;
            fail_status = SubqStatus::EProtocol;
            fail_code = "invalid_sse";
            fail_message = "SSE data payload is not a JSON object";
            return false;
        }
        const Json* error = root.find("error");
        if (error != nullptr && error->type == Json::Type::Object) {
            std::string provider_code = json_string(*error, "code");
            if (provider_code.empty()) provider_code = json_string(*error, "type");
            const std::string provider_message =
                json_string(*error, "message", "provider error event");
            failed = true;
            fail_status = status_for_provider_error(provider_code, provider_message);
            fail_code = provider_code.empty() ? "provider_error" : provider_code;
            fail_message = provider_message;
            return false;
        }

        ++events;
        event.model = json_string(root, "model");
        if (!event.model.empty()) result.model = event.model;
        const Json* choices = root.find("choices");
        if (choices != nullptr && choices->type == Json::Type::Array && !choices->arr.empty()) {
            const Json& choice = choices->arr.front();
            const Json* delta = choice.find("delta");
            if (delta != nullptr && delta->type == Json::Type::Object) {
                event.content_delta = json_string(*delta, "content");
                event.reasoning_delta = json_string(*delta, "reasoning");
                if (event.reasoning_delta.empty()) {
                    event.reasoning_delta = json_string(*delta, "reasoning_content");
                }
            } else if (const Json* msg = choice.find("message");
                       msg != nullptr && msg->type == Json::Type::Object) {
                event.content_delta = json_string(*msg, "content");
                event.reasoning_delta = json_string(*msg, "reasoning");
                if (event.reasoning_delta.empty()) {
                    event.reasoning_delta = json_string(*msg, "reasoning_content");
                }
            }
            const Json* finish = choice.find("finish_reason");
            if (finish != nullptr && finish->type == Json::Type::String) {
                event.finish_reason = finish->str;
            }
        }
        result.content += event.content_delta;
        result.reasoning += event.reasoning_delta;
        if (!event.finish_reason.empty()) {
            result.finish_reason =
                normalize_finish_reason(event.finish_reason, &result.finish_kind);
        }
        /* Only a genuinely present usage object is parsed: an absent one on a
         * later chunk must never overwrite an earlier measurement. */
        if (root.find("usage") != nullptr || root.find("usageMetadata") != nullptr) {
            parse_usage_counters(root, result.usage);
        }
        if (!invoke(event)) {
            aborted = true;
            return false;
        }
        return true;
    });

    const BodySink sink = [&](std::string_view bytes) {
        received.append(bytes);
        return parser.feed(bytes);
    };

    const CallOutcome outcome = perform_call(cfg_, "POST", "/chat/completions", body, &sink);

    result.http_status = outcome.http_status;
    result.tls_cert_sha256 = outcome.tls_cert_sha256;
    result.http_attempts = outcome.attempts;
    result.retry_delays_ms = outcome.retry_delays_ms;
    result.stream_bytes = received.size();
    result.stream_events = events;
    result.stream_done = done_seen;
    if (!received.empty()) {
        result.stream_sha256 = cyber::core::sha256_hex(received);
        /* The receipt hashes what was actually received; stream_done is the
         * only claim that it is a complete stream. */
        result.response_sha256 = result.stream_sha256;
    }

    if (failed) {
        result.status = fail_status;
        result.error_code = redact_secret(fail_code, api_key);
        result.error_message = redact_secret(fail_message, api_key);
        return result;
    }
    if (aborted) {
        result.status = SubqStatus::ETransport;
        result.error_code = abort_code;
        result.error_message =
            abort_message.empty()
                ? "stream callback aborted after " + std::to_string(received.size()) + " bytes"
                : abort_message;
        result.stream_aborted = true;
        return result;
    }
    if (outcome.status != SubqStatus::OK) {
        result.status = outcome.status;
        result.error_code = outcome.error_code;
        result.error_message = outcome.error_message;
        return result;
    }
    if (outcome.http_status < 200 || outcome.http_status >= 300) {
        result.status = status_for_http(outcome.http_status);
        if (result.status == SubqStatus::OK) result.status = SubqStatus::EHttp;
        result.error_code = "http_" + std::to_string(outcome.http_status);
        result.error_message =
            "streaming request returned HTTP " + std::to_string(outcome.http_status);
        return result;
    }
    if (!done_seen) {
        result.status = SubqStatus::ETransport;
        result.error_code = "truncated_stream";
        result.error_message = "SSE stream ended without [DONE] after " +
                               std::to_string(received.size()) + " bytes";
        return result;
    }
    if (result.finish_reason.empty()) {
        result.finish_reason = normalize_finish_reason({}, &result.finish_kind);
    }
    if (!result.usage.any_reported() && result.usage.nodata.empty()) {
        result.usage.nodata = "NODATA:usage-not-reported";
    }
    return result;
}

SubqChatResult SubqClient::conversation_turn(const std::vector<SubqMessage>& messages,
                                             const std::string& metadata_json) {
    const SubqChatOptions options = govern_chat_options(cfg_, SubqChatOptions{});
    if (!cfg_.enable_prefix_elision || messages.size() < 2) {
        return chat_completion(messages, options);
    }

    const size_t prefix_count = messages.size() - 1;
    const std::string prefix = join_prefix(messages, prefix_count);
    const std::string suffix_json = messages_items_json(messages, prefix_count, messages.size());
    std::vector<SubqMessage> suffix;
    suffix.push_back(messages.back());
    const std::string suffix_body = build_chat_request_json(cfg_, suffix, options);
    const PrefixPlan plan = prefix_cache_.plan(cfg_.model, prefix, suffix_body.size());

    if (!plan.hit || conversation_id_.empty() || conversation_prefix_key_ != plan.key) {
        const std::string prefix_json = messages_items_json(messages, 0, prefix_count);
        std::string id;
        const SubqChatResult created = create_conversation(metadata_json, prefix_json, &id);
        if (created.status != SubqStatus::OK || id.empty()) return created;
        conversation_id_ = id;
        conversation_prefix_key_ = plan.key;
    }

    SubqChatResult result = add_conversation_items(conversation_id_, suffix_json);
    result.prefix_cache_hit = plan.hit;
    result.prefix_bytes_reused = plan.prefix_bytes;
    result.request_bytes = suffix_body.size();
    return result;
}

SubqChatResult SubqClient::create_conversation(const std::string& metadata_json,
                                               const std::string& items_json,
                                               std::string*       out_id) {
    std::string body = "{";
    bool first = true;
    if (!metadata_json.empty()) {
        body += "\"metadata\":";
        body += metadata_json;
        first = false;
    }
    if (!items_json.empty()) {
        if (!first) body.push_back(',');
        body += "\"items\":";
        body += items_json;
    }
    body += "}";

    const CallOutcome outcome = perform_call(cfg_, "POST", "/conversations", body);
    SubqChatResult result = conversation_result(cyber::core::generate_hns_id(), outcome,
                                                api_key_from_env(cfg_));
    if (result.status == SubqStatus::OK && out_id != nullptr) {
        Json root;
        JsonParser parser(outcome.body);
        if (parser.parse(root)) *out_id = json_string(root, "id");
    }
    return result;
}

SubqChatResult SubqClient::add_conversation_items(const std::string& conversation_id,
                                                   const std::string& items_json) {
    SubqChatResult result;
    result.hns_id = cyber::core::generate_hns_id();
    if (!valid_conversation_id(conversation_id)) {
        result.status = SubqStatus::EProtocol;
        result.error_code = "invalid_conversation_id";
        result.error_message = "conversation id contains unsupported characters";
        return result;
    }
    const std::string body = "{\"items\":" + (items_json.empty() ? "[]" : items_json) + "}";
    const CallOutcome outcome = perform_call(
        cfg_, "POST", "/conversations/" + conversation_id + "/items", body);
    return conversation_result(result.hns_id, outcome, api_key_from_env(cfg_));
}

SubqChatResult SubqClient::list_conversation_items(const std::string& conversation_id,
                                                    std::string*       out_json) {
    SubqChatResult result;
    result.hns_id = cyber::core::generate_hns_id();
    if (!valid_conversation_id(conversation_id)) {
        result.status = SubqStatus::EProtocol;
        result.error_code = "invalid_conversation_id";
        result.error_message = "conversation id contains unsupported characters";
        return result;
    }
    const CallOutcome outcome = perform_call(
        cfg_, "GET", "/conversations/" + conversation_id + "/items", "");
    result = conversation_result(result.hns_id, outcome, api_key_from_env(cfg_));
    if (result.status == SubqStatus::OK && out_json != nullptr) *out_json = outcome.body;
    return result;
}

SubqStatus SubqClient::delete_conversation(const std::string& conversation_id) {
    if (!valid_conversation_id(conversation_id)) return SubqStatus::EProtocol;
    const CallOutcome outcome = perform_call(
        cfg_, "DELETE", "/conversations/" + conversation_id, "");
    if (outcome.status != SubqStatus::OK) return outcome.status;
    if (outcome.http_status >= 400) return status_for_http(outcome.http_status);
    return SubqStatus::OK;
}

} // namespace cyber::fleet
