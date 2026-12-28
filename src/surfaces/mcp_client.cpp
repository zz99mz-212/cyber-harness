#include "cyber/mcp_client.hpp"

#include "cyber/child_env.hpp"
#include "cyber/mcp_transport.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cctype>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

extern char** environ;

namespace cyber::mcp_client {

const char* mcp_error_name(McpError err) noexcept {
    switch (err) {
        case McpError::None:       return "None";
        case McpError::Etransport: return "Etransport";
        case McpError::Etimeout:   return "Etimeout";
        case McpError::Eprotocol:  return "Eprotocol";
        case McpError::Etool:      return "Etool";
        case McpError::Eegress:    return "Eegress";
        case McpError::Ebudget:    return "Ebudget";
        case McpError::Enodata:    return "Enodata";
        case McpError::Eauth:      return "Eauth";
        case McpError::Eauthority: return "Eauthority";
        case McpError::Ecancelled: return "Ecancelled";
    }
    return "Etransport";
}

const char* mcp_authority_role_name(McpAuthorityRole role) noexcept {
    switch (role) {
        case McpAuthorityRole::None:        return "none";
        case McpAuthorityRole::Authority:   return "authority";
        case McpAuthorityRole::Subordinate: return "subordinate";
    }
    return "none";
}

namespace {

std::string json_quote(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    static const char* kHex = "0123456789abcdef";
    for (const unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xF]);
                    out.push_back(kHex[c & 0xF]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

bool is_loopback_host_text(std::string_view host) {
    std::string lower(host);
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return lower == "localhost" || lower == "127.0.0.1" || lower == "::1" ||
           lower == "[::1]";
}

/* =========================================================================
 * Small dependency-free JSON field scanner.  It validates structure and
 * returns raw spans for object members, so nested objects/arrays/escapes are
 * never misread as a flat substring search would.
 * ========================================================================= */

struct Span {
    size_t begin = 0;
    size_t end   = 0;
    bool   valid = false;
};

int64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

void skip_ws(std::string_view s, size_t& i) {
    while (i < s.size()) {
        const char c = s[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            ++i;
        } else {
            break;
        }
    }
}

void append_utf8(std::string& out, unsigned cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool parse_string(std::string_view s, size_t& i, std::string* out) {
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i++]);
        if (c == '"') return true;
        if (c < 0x20) return false;
        if (c != '\\') {
            if (out) out->push_back(static_cast<char>(c));
            continue;
        }
        if (i >= s.size()) return false;
        const char esc = s[i++];
        switch (esc) {
            case '"':  if (out) out->push_back('"');  break;
            case '\\': if (out) out->push_back('\\'); break;
            case '/':  if (out) out->push_back('/');  break;
            case 'b':  if (out) out->push_back('\b'); break;
            case 'f':  if (out) out->push_back('\f'); break;
            case 'n':  if (out) out->push_back('\n'); break;
            case 'r':  if (out) out->push_back('\r'); break;
            case 't':  if (out) out->push_back('\t'); break;
            case 'u': {
                if (i + 4 > s.size()) return false;
                unsigned cp = 0;
                for (int k = 0; k < 4; ++k) {
                    const int h = hex_val(s[i + static_cast<size_t>(k)]);
                    if (h < 0) return false;
                    cp = (cp << 4) | static_cast<unsigned>(h);
                }
                i += 4;
                if (out) append_utf8(*out, cp);
                break;
            }
            default: return false;
        }
    }
    return false;
}

bool skip_value(std::string_view s, size_t& i) {
    skip_ws(s, i);
    if (i >= s.size()) return false;
    const char c = s[i];
    if (c == '"') return parse_string(s, i, nullptr);
    if (c == '{') {
        ++i;
        skip_ws(s, i);
        if (i < s.size() && s[i] == '}') {
            ++i;
            return true;
        }
        for (;;) {
            skip_ws(s, i);
            if (!parse_string(s, i, nullptr)) return false;
            skip_ws(s, i);
            if (i >= s.size() || s[i] != ':') return false;
            ++i;
            if (!skip_value(s, i)) return false;
            skip_ws(s, i);
            if (i < s.size() && s[i] == ',') {
                ++i;
                continue;
            }
            if (i < s.size() && s[i] == '}') {
                ++i;
                return true;
            }
            return false;
        }
    }
    if (c == '[') {
        ++i;
        skip_ws(s, i);
        if (i < s.size() && s[i] == ']') {
            ++i;
            return true;
        }
        for (;;) {
            if (!skip_value(s, i)) return false;
            skip_ws(s, i);
            if (i < s.size() && s[i] == ',') {
                ++i;
                continue;
            }
            if (i < s.size() && s[i] == ']') {
                ++i;
                return true;
            }
            return false;
        }
    }
    if (c == 't') {
        if (s.substr(i, 4) == "true") {
            i += 4;
            return true;
        }
        return false;
    }
    if (c == 'f') {
        if (s.substr(i, 5) == "false") {
            i += 5;
            return true;
        }
        return false;
    }
    if (c == 'n') {
        if (s.substr(i, 4) == "null") {
            i += 4;
            return true;
        }
        return false;
    }
    /* number */
    const size_t start = i;
    if (i < s.size() && (s[i] == '-' || s[i] == '+')) ++i;
    bool digits = false;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
        ++i;
        digits = true;
    }
    if (i < s.size() && s[i] == '.') {
        ++i;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    }
    if (i < s.size() && (s[i] == 'e' || s[i] == 'E')) {
        ++i;
        if (i < s.size() && (s[i] == '-' || s[i] == '+')) ++i;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    }
    return digits && i > start;
}

/* Find a member of the object beginning at obj_begin; returns its raw value. */
Span find_field(std::string_view s, size_t obj_begin, std::string_view key) {
    size_t i = obj_begin;
    skip_ws(s, i);
    if (i >= s.size() || s[i] != '{') return {};
    ++i;
    skip_ws(s, i);
    if (i < s.size() && s[i] == '}') return {};
    for (;;) {
        skip_ws(s, i);
        std::string k;
        if (!parse_string(s, i, &k)) return {};
        skip_ws(s, i);
        if (i >= s.size() || s[i] != ':') return {};
        ++i;
        skip_ws(s, i);
        const size_t vb = i;
        if (!skip_value(s, i)) return {};
        if (k == key) return Span{vb, i, true};
        skip_ws(s, i);
        if (i < s.size() && s[i] == ',') {
            ++i;
            continue;
        }
        if (i < s.size() && s[i] == '}') return {};
        return {};
    }
}

bool get_string_field(std::string_view s, Span obj, std::string_view key, std::string& out) {
    const Span v = find_field(s, obj.begin, key);
    if (!v.valid) return false;
    size_t i = v.begin;
    return parse_string(s, i, &out);
}

std::string typed(McpError e, std::string_view detail) {
    std::string out = mcp_error_name(e);
    if (!detail.empty()) {
        out += ": ";
        out.append(detail);
    }
    return out;
}

bool is_valid_json_object(std::string_view s) {
    size_t i = 0;
    skip_ws(s, i);
    if (i >= s.size() || s[i] != '{') return false;
    if (!skip_value(s, i)) return false;
    skip_ws(s, i);
    return i == s.size();
}

/* write() without letting a dead peer raise SIGPIPE in this thread. */
ssize_t write_no_sigpipe(int fd, const void* buf, size_t n) {
    sigset_t pipe_set;
    sigset_t old_set;
    sigemptyset(&pipe_set);
    sigaddset(&pipe_set, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipe_set, &old_set);
    ssize_t r;
    do {
        r = ::write(fd, buf, n);
    } while (r < 0 && errno == EINTR);
    const int saved = errno;
    if (r < 0 && saved == EPIPE) {
        const timespec zero{0, 0};
        while (sigtimedwait(&pipe_set, nullptr, &zero) < 0 && errno == EINTR) {
        }
    }
    pthread_sigmask(SIG_SETMASK, &old_set, nullptr);
    errno = saved;
    return r;
}

bool set_nonblocking_fd(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    if ((flags & O_NONBLOCK) != 0) return true;
    return ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

/* 1 = ready, 0 = deadline expired, -1 = poll error. */
int wait_fd(int fd, short events, int64_t deadline) {
    for (;;) {
        const int64_t rem = deadline - now_ms();
        if (rem <= 0) return 0;
        pollfd p{};
        p.fd     = fd;
        p.events = events;
        const int rc = ::poll(&p, 1, static_cast<int>(std::min<int64_t>(rem, INT_MAX)));
        if (rc > 0) {
            if (p.revents & POLLNVAL) return -1;
            return 1;
        }
        if (rc == 0) return 0;
        if (errno == EINTR) continue;
        return -1;
    }
}

} // namespace

/* =========================================================================
 * Implementation state
 * ========================================================================= */

struct McpClient::Impl {
    McpClient::Transport transport = McpClient::Transport::Stdio;
    int   read_fd  = -1;
    int   write_fd = -1;
    pid_t child_pid = -1;

    uint32_t timeout_ms         = 30000;
    size_t   max_response_bytes = 16u * 1024u * 1024u;

    std::vector<std::string> allowlist;
    std::vector<std::string> tls_required_hosts;
    McpTlsPolicy tls_policy;
    std::string auth_token;
    std::string client_name = "cyber-harness-mcp-client";

    std::string authority_id;
    McpAuthorityRole authority_role = McpAuthorityRole::None;
    std::string expected_authority;
    std::string server_authority_id;
    std::string server_authority_role;

    std::string expected_session;
    bool require_session_bound = false;

    size_t max_request_bytes = 4u * 1024u * 1024u;

    std::string http_host;
    uint16_t    http_port = 0;
    bool        http_need_reconnect = false;
    std::string uds_path;
    std::string session_id;

    std::string protocol_version;
    std::string server_name;
    uint64_t    next_id        = 1;
    std::atomic<uint64_t> last_request_id{0};
    std::atomic<uint64_t> inflight_id{0};
    std::atomic<bool>     cancel_flag{false};
    std::mutex            cancel_mu;
    std::string           cancel_reason;
    uint64_t              cancelled_request_id = 0;

    std::string rx_buf;

    McpError    last_error = McpError::None;
    std::string last_error_message;

    bool initialized = false;

    bool fail(McpError e, std::string detail) {
        last_error         = e;
        last_error_message = std::move(detail);
        return false;
    }

    bool connected() const { return read_fd >= 0; }

    ssize_t read_some(char* buf, size_t cap, int64_t deadline,
                      McpError& e, std::string& detail) {
        for (;;) {
            if (cancel_flag.load(std::memory_order_relaxed)) {
                e      = McpError::Ecancelled;
                detail = "request cancelled";
                return -3;
            }
            const int64_t now = now_ms();
            if (now >= deadline) {
                e      = McpError::Etimeout;
                detail = "read timed out";
                return -2;
            }
            /* Slice poll waits so a cancel from another thread is observed
             * within a bounded interval instead of at the full deadline. */
            const int64_t slice = std::min<int64_t>(deadline, now + 25);
            const int w = wait_fd(read_fd, POLLIN, slice);
            if (w == 0) continue;
            if (w < 0) {
                e      = McpError::Etransport;
                detail = "poll failed on read";
                return -1;
            }
            const ssize_t n = ::read(read_fd, buf, cap);
            if (n >= 0) return n;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (errno == ECONNRESET || errno == ENOTCONN) {
                e      = McpError::Etransport;
                detail = "connection reset";
                return -1;
            }
            e      = McpError::Etransport;
            detail = std::string("read failed: ") + std::strerror(errno);
            return -1;
        }
    }

    bool write_all(std::string_view data, int64_t deadline,
                   McpError& e, std::string& detail) {
        size_t off = 0;
        while (off < data.size()) {
            const int w = wait_fd(write_fd, POLLOUT, deadline);
            if (w == 0) {
                e      = McpError::Etimeout;
                detail = "write timed out";
                return false;
            }
            if (w < 0) {
                e      = McpError::Etransport;
                detail = "poll failed on write";
                return false;
            }
            const ssize_t n = write_no_sigpipe(write_fd, data.data() + off, data.size() - off);
            if (n > 0) {
                off += static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            e      = McpError::Etransport;
            detail = std::string("write failed: ") + std::strerror(errno);
            return false;
        }
        return true;
    }

    bool read_line(std::string& line, int64_t deadline,
                   McpError& e, std::string& detail) {
        for (;;) {
            const size_t pos = rx_buf.find('\n');
            if (pos != std::string::npos) {
                if (pos > max_response_bytes) {
                    e      = McpError::Ebudget;
                    detail = "response exceeds max_response_bytes";
                    return false;
                }
                line = rx_buf.substr(0, pos);
                rx_buf.erase(0, pos + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                return true;
            }
            if (rx_buf.size() > max_response_bytes) {
                e      = McpError::Ebudget;
                detail = "response exceeds max_response_bytes";
                return false;
            }
            char tmp[8192];
            const ssize_t n = read_some(tmp, sizeof tmp, deadline, e, detail);
            if (n < 0) return false;
            if (n == 0) {
                e      = McpError::Etransport;
                detail = "connection closed";
                return false;
            }
            rx_buf.append(tmp, static_cast<size_t>(n));
        }
    }

    bool open_tcp(int64_t deadline, McpError& e, std::string& detail);
    bool http_post(std::string_view body, std::string& response,
                   int64_t deadline, McpError& e, std::string& detail);

    bool exchange(std::string_view method, std::string_view params,
                  std::string& response, std::string& err);
};

/* -------------------------------------------------------------------------
 * HTTP/1.1 POST.  Plaintext only on loopback (TLS fails closed upstream in
 * connect_https / connect_http policy).  Bearer auth and Mcp-Session-Id are
 * bounded; a mid-session session-id change is an authority failure.
 * ---------------------------------------------------------------------- */
bool McpClient::Impl::open_tcp(int64_t deadline, McpError& e, std::string& detail) {
    addrinfo hints{};
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const std::string port_str = std::to_string(http_port);
    const int rc = ::getaddrinfo(http_host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || res == nullptr) {
        e      = McpError::Etransport;
        detail = "resolve failed for " + http_host + ": " + ::gai_strerror(rc);
        return false;
    }
    int fd = -1;
    for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) continue;
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            ::close(fd);
            fd = -1;
            continue;
        }
        int cr = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (cr != 0 && errno == EINPROGRESS) {
            const int w = wait_fd(fd, POLLOUT, deadline);
            if (w == 1) {
                int so_err = 0;
                socklen_t len = sizeof so_err;
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) {
                    cr = 0;
                }
            } else if (w == 0) {
                e      = McpError::Etimeout;
                detail = "connect timed out to " + http_host + ":" + port_str;
                ::close(fd);
                fd = -1;
                break;
            }
        }
        if (cr == 0) {
            /* Keep O_NONBLOCK so write_all is poll-deadline bounded. */
            break;
        }
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    if (fd < 0) {
        if (e == McpError::None) {
            e      = McpError::Etransport;
            detail = "connect failed to " + http_host + ":" + port_str;
        }
        return false;
    }
    read_fd  = fd;
    write_fd = fd;
    return true;
}

bool McpClient::Impl::http_post(std::string_view body, std::string& response,
                                int64_t deadline, McpError& e, std::string& detail) {
    /* The server (and conformant Streamable HTTP peers) may answer with
     * Connection: close / one request per connection.  Reopen before the next
     * request instead of writing into a closed socket. */
    if (http_need_reconnect || read_fd < 0) {
        if (read_fd >= 0) ::close(read_fd);
        if (write_fd >= 0 && write_fd != read_fd) ::close(write_fd);
        read_fd  = -1;
        write_fd = -1;
        if (!open_tcp(deadline, e, detail)) return false;
        http_need_reconnect = false;
    }
    std::string req = "POST /mcp HTTP/1.1\r\nHost: " + http_host;
    if (http_port != 0) req += ":" + std::to_string(http_port);
    req += "\r\nContent-Type: application/json\r\n";
    req += "Accept: application/json, text/event-stream\r\n";
    req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    if (!protocol_version.empty()) {
        req += "MCP-Protocol-Version: " + protocol_version + "\r\n";
    }
    if (!auth_token.empty()) req += "Authorization: Bearer " + auth_token + "\r\n";
    if (!session_id.empty()) req += "Mcp-Session-Id: " + session_id + "\r\n";
    req += "Connection: keep-alive\r\n\r\n";
    req.append(body);

    if (!write_all(req, deadline, e, detail)) return false;

    /* Read headers. */
    std::string buf;
    size_t hdr_end = std::string::npos;
    while ((hdr_end = buf.find("\r\n\r\n")) == std::string::npos) {
        if (buf.size() > max_response_bytes) {
            e      = McpError::Ebudget;
            detail = "HTTP headers exceed max_response_bytes";
            return false;
        }
        char tmp[4096];
        const ssize_t n = read_some(tmp, sizeof tmp, deadline, e, detail);
        if (n == -2) return false;
        if (n < 0) return false;
        if (n == 0) {
            e      = McpError::Etransport;
            detail = "connection closed while reading HTTP headers";
            return false;
        }
        buf.append(tmp, static_cast<size_t>(n));
    }

    /* Status line. */
    const size_t eol = buf.find("\r\n");
    const std::string status_line = buf.substr(0, eol == std::string::npos ? hdr_end : eol);
    int status = 0;
    {
        const size_t sp1 = status_line.find(' ');
        if (sp1 != std::string::npos) {
            status = std::atoi(status_line.c_str() + sp1 + 1);
        }
    }

    /* Headers. */
    size_t content_length = 0;
    bool   has_length     = false;
    bool   chunked        = false;
    bool   sse            = false;
    bool   close_conn     = status_line.rfind("HTTP/1.0", 0) == 0;
    size_t line_start     = (eol == std::string::npos) ? hdr_end : eol + 2;
    while (line_start < hdr_end) {
        size_t line_end = buf.find("\r\n", line_start);
        if (line_end == std::string::npos || line_end > hdr_end) line_end = hdr_end;
        const std::string line = buf.substr(line_start, line_end - line_start);
        const size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string key = line.substr(0, colon);
            std::string val = line.substr(colon + 1);
            const size_t a = val.find_first_not_of(" \t");
            val = (a == std::string::npos) ? std::string() : val.substr(a);
            for (char& c : key) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (key == "content-length") {
                content_length = static_cast<size_t>(std::strtoull(val.c_str(), nullptr, 10));
                has_length     = true;
            } else if (key == "transfer-encoding") {
                std::string lower = val;
                for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (lower.find("chunked") != std::string::npos) chunked = true;
            } else if (key == "content-type") {
                std::string lower = val;
                for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (lower.find("text/event-stream") != std::string::npos) sse = true;
            } else if (key == "connection") {
                std::string lower = val;
                for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (lower.find("close") != std::string::npos) close_conn = true;
            } else if (key == "mcp-session-id") {
                if (val.find('\r') != std::string::npos ||
                    val.find('\n') != std::string::npos) {
                    e      = McpError::Eprotocol;
                    detail = "malformed Mcp-Session-Id header";
                    return false;
                }
                if (!session_id.empty() && val != session_id) {
                    e      = McpError::Eauthority;
                    detail = "session id changed mid-connection (CW_A23_SECOND_AUTHORITY)";
                    return false;
                }
                session_id = val;
            }
        }
        line_start = line_end + 2;
    }

    http_need_reconnect = close_conn;
    std::string rest = buf.substr(hdr_end + 4);

    auto read_more = [&]() -> bool {
        char tmp[8192];
        const ssize_t n = read_some(tmp, sizeof tmp, deadline, e, detail);
        if (n == -2) return false;
        if (n < 0) return false;
        if (n == 0) {
            e      = McpError::Etransport;
            detail = "connection closed while reading HTTP body";
            return false;
        }
        rest.append(tmp, static_cast<size_t>(n));
        if (rest.size() > max_response_bytes) {
            e      = McpError::Ebudget;
            detail = "HTTP body exceeds max_response_bytes";
            return false;
        }
        return true;
    };

    std::string payload;
    if (chunked) {
        size_t pos = 0;
        for (;;) {
            size_t nl = rest.find("\r\n", pos);
            while (nl == std::string::npos) {
                if (!read_more()) return false;
                nl = rest.find("\r\n", pos);
            }
            const std::string size_line = rest.substr(pos, nl - pos);
            const size_t semi = size_line.find(';');
            const std::string hex = size_line.substr(0, semi);
            const unsigned long sz = std::strtoul(hex.c_str(), nullptr, 16);
            pos = nl + 2;
            if (sz == 0) break;
            while (rest.size() < pos + sz + 2) {
                if (!read_more()) return false;
            }
            payload.append(rest, pos, sz);
            if (payload.size() > max_response_bytes) {
                e      = McpError::Ebudget;
                detail = "HTTP body exceeds max_response_bytes";
                return false;
            }
            pos += sz + 2;
        }
    } else if (has_length) {
        if (content_length > max_response_bytes) {
            e      = McpError::Ebudget;
            detail = "HTTP Content-Length exceeds max_response_bytes";
            return false;
        }
        while (rest.size() < content_length) {
            if (!read_more()) return false;
        }
        payload = rest.substr(0, content_length);
    } else {
        size_t nl = rest.find('\n');
        while (nl == std::string::npos) {
            if (!read_more()) return false;
            nl = rest.find('\n');
        }
        payload = rest.substr(0, nl);
        if (!payload.empty() && payload.back() == '\r') payload.pop_back();
    }

    if (sse) {
        /* Minimal SSE: take the first "data:" payload. */
        std::string data;
        size_t pos = 0;
        while (pos < payload.size()) {
            const size_t nl = payload.find('\n', pos);
            const size_t end = (nl == std::string::npos) ? payload.size() : nl;
            std::string line = payload.substr(pos, end - pos);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.rfind("data:", 0) == 0) {
                data = line.substr(5);
                const size_t a = data.find_first_not_of(" \t");
                data = (a == std::string::npos) ? std::string() : data.substr(a);
                if (!data.empty()) break;
            }
            pos = (nl == std::string::npos) ? payload.size() : nl + 1;
        }
        payload = std::move(data);
    }

    if (payload.empty() && (status < 200 || status >= 300)) {
        if (status == 401 || status == 403) {
            e      = McpError::Eauth;
            detail = "HTTP status " + std::to_string(status) + " unauthorized";
        } else if (status == 429) {
            e      = McpError::Ebudget;
            detail = "HTTP status 429 rate limited";
        } else {
            e      = McpError::Etransport;
            detail = "HTTP status " + std::to_string(status);
        }
        return false;
    }
    response = std::move(payload);
    return true;
}

bool McpClient::Impl::exchange(std::string_view method, std::string_view params,
                               std::string& response, std::string& err) {
    if (!connected()) {
        err = typed(McpError::Etransport, "not connected");
        fail(McpError::Etransport, "not connected");
        return false;
    }
    const uint64_t id = next_id++;
    last_request_id.store(id, std::memory_order_relaxed);
    std::string req = "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                      ",\"method\":" + json_quote(method);
    if (!params.empty()) req += ",\"params\":" + std::string(params);
    req += "}";
    if (req.size() + 1 > max_request_bytes) {
        const std::string detail = "request exceeds max_request_bytes";
        fail(McpError::Ebudget, detail);
        err = typed(McpError::Ebudget, detail);
        return false;
    }

    const int64_t deadline = now_ms() + static_cast<int64_t>(timeout_ms);
    McpError e = McpError::None;
    std::string detail;

    inflight_id.store(id, std::memory_order_relaxed);
    struct InflightGuard {
        std::atomic<uint64_t>& slot;
        std::atomic<bool>& flag;
        ~InflightGuard() {
            slot.store(0, std::memory_order_relaxed);
            flag.store(false, std::memory_order_relaxed);
        }
    } guard{inflight_id, cancel_flag};

    if (transport != McpClient::Transport::Http) {
        if (!write_all(std::string(req) + "\n", deadline, e, detail)) {
            fail(e, detail);
            err = typed(e, detail);
            return false;
        }
    }

    /* Propagate cancellation to the peer.  The peer receipts
     * notifications/cancelled; the cancelled id is remembered so a late
     * response is skipped, not misread. */
    auto propagate_cancel = [&]() {
        if (!connected()) return;
        std::string reason = "client-cancelled";
        {
            std::lock_guard<std::mutex> lk(cancel_mu);
            if (!cancel_reason.empty()) reason = cancel_reason;
        }
        const std::string note =
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\","
            "\"params\":{\"requestId\":" + std::to_string(id) +
            ",\"reason\":" + json_quote(reason) + "}}";
        const int64_t cancel_deadline =
            now_ms() + static_cast<int64_t>(std::min<uint32_t>(timeout_ms, 500u));
        McpError ce = McpError::None;
        std::string cd;
        cancel_flag.store(false, std::memory_order_relaxed);
        if (transport == McpClient::Transport::Http) {
            http_need_reconnect = true;
            std::string ignored;
            (void)http_post(note, ignored, cancel_deadline, ce, cd);
        } else {
            (void)write_all(note + "\n", cancel_deadline, ce, cd);
            cancelled_request_id = id;
        }
    };

    /* Read one frame (or, for a stdio/UDS stream, keep reading past server
     * notifications until the reply to this request arrives) and validate it
     * before any caller interprets it.  A malformed, batch or mis-correlated
     * reply is a typed protocol error, never an empty success. */
    for (;;) {
        if (transport == McpClient::Transport::Http) {
            if (!http_post(req, response, deadline, e, detail)) {
                if (e == McpError::Ecancelled) propagate_cancel();
                fail(e, detail);
                err = typed(e, detail);
                return false;
            }
        } else if (!read_line(response, deadline, e, detail)) {
            if (e == McpError::Ecancelled) propagate_cancel();
            fail(e, detail);
            err = typed(e, detail);
            return false;
        }

        if (response.empty()) {
            fail(McpError::Eprotocol, "empty response body");
            err = typed(McpError::Eprotocol, "empty response body");
            return false;
        }

        size_t i = 0;
        skip_ws(response, i);
        if (i < response.size() && response[i] == '[') {
            fail(McpError::Eprotocol,
                 "JSON-RPC batch responses are not supported by MCP 2025-11-25");
            err = typed(McpError::Eprotocol, last_error_message);
            response.clear();
            return false;
        }
        if (i >= response.size() || response[i] != '{' || !skip_value(response, i)) {
            fail(McpError::Eprotocol, "malformed JSON-RPC response");
            err = typed(McpError::Eprotocol, last_error_message);
            response.clear();
            return false;
        }
        skip_ws(response, i);
        if (i != response.size()) {
            fail(McpError::Eprotocol, "trailing data after JSON-RPC response");
            err = typed(McpError::Eprotocol, last_error_message);
            response.clear();
            return false;
        }

        std::string version;
        if (!get_string_field(response, Span{0, response.size(), true}, "jsonrpc",
                              version) ||
            version != "2.0") {
            fail(McpError::Eprotocol, "invalid JSON-RPC version in response");
            err = typed(McpError::Eprotocol, last_error_message);
            response.clear();
            return false;
        }

        const Span id_span = find_field(response, 0, "id");
        if (!id_span.valid) {
            /* A notification (no id) may be interleaved; it is not our reply.
             * HTTP has no line framing to read the next message, so there it is
             * a protocol error. */
            if (transport != McpClient::Transport::Http &&
                find_field(response, 0, "method").valid) {
                response.clear();
                continue;
            }
            fail(McpError::Eprotocol, "JSON-RPC response missing id");
            err = typed(McpError::Eprotocol, last_error_message);
            response.clear();
            return false;
        }

        std::string got = response.substr(id_span.begin, id_span.end - id_span.begin);
        const size_t a = got.find_first_not_of(" \t\r\n");
        const size_t b = got.find_last_not_of(" \t\r\n");
        got = (a == std::string::npos) ? std::string() : got.substr(a, b - a + 1);
        const std::string want = std::to_string(id);
        if (got != want) {
            /* A response to a cancelled request may arrive late on the same
             * stream.  Skip exactly that stale id once; every other mismatch
             * remains a protocol error. */
            if (transport != McpClient::Transport::Http &&
                cancelled_request_id != 0 &&
                got == std::to_string(cancelled_request_id)) {
                cancelled_request_id = 0;
                response.clear();
                continue;
            }
            fail(McpError::Eprotocol,
                 "JSON-RPC response id mismatch: expected " + want + ", got " + got);
            err = typed(McpError::Eprotocol, last_error_message);
            response.clear();
            return false;
        }
        return true;
    }
}

/* =========================================================================
 * Public API
 * ========================================================================= */

McpClient::McpClient() : impl_(std::make_unique<Impl>()) {}

McpClient::~McpClient() {
    if (impl_) shutdown();
}

McpClient::McpClient(McpClient&&) noexcept = default;
McpClient& McpClient::operator=(McpClient&&) noexcept = default;

void McpClient::set_timeout_ms(uint32_t ms) noexcept {
    if (impl_) impl_->timeout_ms = ms;
}

uint32_t McpClient::timeout_ms() const noexcept {
    return impl_ ? impl_->timeout_ms : 0;
}

void McpClient::set_max_response_bytes(size_t bytes) noexcept {
    if (impl_) impl_->max_response_bytes = bytes;
}

size_t McpClient::max_response_bytes() const noexcept {
    return impl_ ? impl_->max_response_bytes : 0;
}

void McpClient::set_max_request_bytes(size_t bytes) noexcept {
    if (impl_ && bytes > 0) impl_->max_request_bytes = bytes;
}

size_t McpClient::max_request_bytes() const noexcept {
    return impl_ ? impl_->max_request_bytes : 0;
}

void McpClient::set_tls_policy(const McpTlsPolicy& policy) {
    if (impl_) impl_->tls_policy = policy;
}

McpTlsPolicy McpClient::tls_policy() const {
    return impl_ ? impl_->tls_policy : McpTlsPolicy{};
}

bool McpClient::tls_configured() const noexcept {
    return impl_ && impl_->tls_policy.configured();
}

void McpClient::require_tls_for_host(const std::string& host) {
    if (!impl_) return;
    std::string lower = host;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (std::find(impl_->tls_required_hosts.begin(), impl_->tls_required_hosts.end(),
                  lower) == impl_->tls_required_hosts.end()) {
        impl_->tls_required_hosts.push_back(std::move(lower));
    }
}

bool McpClient::host_requires_tls(const std::string& host) const {
    if (!impl_) return false;
    std::string lower = host;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return std::find(impl_->tls_required_hosts.begin(), impl_->tls_required_hosts.end(),
                     lower) != impl_->tls_required_hosts.end();
}

bool McpClient::set_auth_token(const std::string& token) {
    if (!impl_ || token.empty()) return false;
    for (const unsigned char c : token) {
        if (c <= 0x20 || c >= 0x7f) return false;
    }
    impl_->auth_token = token;
    return true;
}

void McpClient::clear_auth_token() {
    if (impl_) impl_->auth_token.clear();
}

bool McpClient::auth_configured() const noexcept {
    return impl_ && !impl_->auth_token.empty();
}

void McpClient::set_client_name(const std::string& name) {
    if (impl_ && !name.empty()) impl_->client_name = name;
}

const std::string& McpClient::client_name() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->client_name : empty;
}

void McpClient::set_authority(const std::string& authority_id, McpAuthorityRole role) {
    if (!impl_) return;
    impl_->authority_id = authority_id;
    impl_->authority_role =
        authority_id.empty() ? McpAuthorityRole::None : role;
}

void McpClient::set_expected_authority(const std::string& authority_id) {
    if (impl_) impl_->expected_authority = authority_id;
}

const std::string& McpClient::authority_id() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->authority_id : empty;
}

McpAuthorityRole McpClient::authority_role() const noexcept {
    return impl_ ? impl_->authority_role : McpAuthorityRole::None;
}

const std::string& McpClient::expected_authority() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->expected_authority : empty;
}

const std::string& McpClient::server_authority_id() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->server_authority_id : empty;
}

const std::string& McpClient::server_authority_role() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->server_authority_role : empty;
}

void McpClient::set_expected_session(const std::string& session_id) {
    if (impl_) impl_->expected_session = session_id;
}

void McpClient::set_require_session_bound(bool require) noexcept {
    if (impl_) impl_->require_session_bound = require;
}

bool McpClient::require_session_bound() const noexcept {
    return impl_ && impl_->require_session_bound;
}

const std::string& McpClient::session_id() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->session_id : empty;
}

void McpClient::allow_host(const std::string& host) {
    if (!impl_) return;
    std::string lower = host;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (std::find(impl_->allowlist.begin(), impl_->allowlist.end(), lower) ==
        impl_->allowlist.end()) {
        impl_->allowlist.push_back(std::move(lower));
    }
}

bool McpClient::host_allowed(const std::string& host) const {
    if (!impl_) return false;
    std::string lower = host;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return std::find(impl_->allowlist.begin(), impl_->allowlist.end(), lower) !=
           impl_->allowlist.end();
}

bool McpClient::connect_stdio(const std::string& program, const std::vector<std::string>& args) {
    if (!impl_) return false;
    shutdown();

    int in_pipe[2]  = {-1, -1};
    int out_pipe[2] = {-1, -1};
    if (::pipe2(in_pipe, O_CLOEXEC) != 0) {
        return impl_->fail(McpError::Etransport,
                           std::string("pipe2 failed: ") + std::strerror(errno));
    }
    if (::pipe2(out_pipe, O_CLOEXEC) != 0) {
        const int saved = errno;
        ::close(in_pipe[0]);
        ::close(in_pipe[1]);
        return impl_->fail(McpError::Etransport,
                           std::string("pipe2 failed: ") + std::strerror(saved));
    }

    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    argv.push_back(const_cast<char*>(program.c_str()));
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        ::close(in_pipe[0]);
        ::close(in_pipe[1]);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        return impl_->fail(McpError::Etransport, "posix_spawn_file_actions_init failed");
    }
    (void)posix_spawn_file_actions_adddup2(&actions, in_pipe[0], STDIN_FILENO);
    (void)posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
    (void)posix_spawn_file_actions_addclose(&actions, in_pipe[0]);
    (void)posix_spawn_file_actions_addclose(&actions, in_pipe[1]);
    (void)posix_spawn_file_actions_addclose(&actions, out_pipe[0]);
    (void)posix_spawn_file_actions_addclose(&actions, out_pipe[1]);

    pid_t pid = -1;
    /* Zero-trust child environment: an MCP server process never inherits the
     * harness's SKIP_* escape hatches; every other variable is preserved. */
    const cyber::childenv::ChildEnv child_env(environ);
    const int spawn_rc =
        posix_spawnp(&pid, program.c_str(), &actions, nullptr, argv.data(), child_env.data());
    posix_spawn_file_actions_destroy(&actions);
    if (spawn_rc != 0) {
        ::close(in_pipe[0]);
        ::close(in_pipe[1]);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        return impl_->fail(McpError::Etransport,
                           std::string("spawn failed: ") + std::strerror(spawn_rc));
    }

    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    if (!set_nonblocking_fd(in_pipe[1]) || !set_nonblocking_fd(out_pipe[0])) {
        const int saved = errno;
        ::close(in_pipe[1]);
        ::close(out_pipe[0]);
        ::kill(pid, SIGKILL);
        ::waitpid(pid, nullptr, 0);
        return impl_->fail(McpError::Etransport,
                           std::string("failed to set pipe nonblocking: ") +
                               std::strerror(saved));
    }
    impl_->write_fd  = in_pipe[1];
    impl_->read_fd   = out_pipe[0];
    impl_->child_pid = pid;
    impl_->transport = Transport::Stdio;
    return true;
}

bool McpClient::connect_http(const std::string& host, uint16_t port) {
    if (!impl_) return false;
    shutdown();
    impl_->transport = Transport::Http;

    /* Allowlist check stays first: no DNS/socket/auth work for denied hosts. */
    if (!host_allowed(host)) {
        return impl_->fail(McpError::Eegress, "host not in egress allowlist: " + host);
    }
    if (host_requires_tls(host)) {
        return impl_->fail(
            McpError::Enodata,
            "NODATA:tls-required-no-plaintext-downgrade:CW_A23_TLS_DOWNGRADE:" + host);
    }
    const bool loopback = is_loopback_host_text(host);
    if (!impl_->auth_token.empty() && !loopback) {
        return impl_->fail(
            McpError::Enodata,
            "NODATA:tls-required-for-bearer:CW_A23_TLS_DOWNGRADE:" + host);
    }
    if (impl_->auth_token.empty() && !loopback) {
        return impl_->fail(
            McpError::Enodata,
            "NODATA:auth-not-configured:anonymous-nonloopback-refused:" + host);
    }

    addrinfo hints{};
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const std::string port_str = std::to_string(port);
    const int rc = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || res == nullptr) {
        return impl_->fail(McpError::Etransport,
                           "resolve failed for " + host + ": " + ::gai_strerror(rc));
    }

    const int64_t deadline = now_ms() + static_cast<int64_t>(impl_->timeout_ms);
    int fd = -1;
    for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) continue;
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            ::close(fd);
            fd = -1;
            continue;
        }
        int cr = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (cr != 0 && errno == EINPROGRESS) {
            const int w = wait_fd(fd, POLLOUT, deadline);
            if (w == 1) {
                int so_err = 0;
                socklen_t len = sizeof so_err;
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) {
                    cr = 0;
                }
            }
        } else if (cr == 0) {
            /* connected immediately */
        }
        if (cr == 0) {
            /* Keep O_NONBLOCK so write_all is poll-deadline bounded. */
            break;
        }
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);

    if (fd < 0) {
        return impl_->fail(McpError::Etransport, "connect failed to " + host + ":" + port_str);
    }
    impl_->read_fd   = fd;
    impl_->write_fd  = fd;
    impl_->http_host = host;
    impl_->http_port = port;
    impl_->http_need_reconnect = false;
    return true;
}

bool McpClient::connect_https(const std::string& host, uint16_t port) {
    if (!impl_) return false;
    (void)port;
    shutdown();
    impl_->transport = Transport::Http;
    if (!host_allowed(host)) {
        return impl_->fail(McpError::Eegress, "host not in egress allowlist: " + host);
    }
    if (!impl_->tls_policy.configured()) {
        return impl_->fail(
            McpError::Enodata,
            "NODATA:tls-credentials-missing:CW_A23_TLS_DOWNGRADE (no plaintext fallback)");
    }
    /* Classify the configured material before refusing: a bad path is a
     * different, actionable NODATA than "valid material, no TLS stack". */
    const std::string material =
        cyber::mcp_transport::tls_material_state(impl_->tls_policy.client_cert_file,
                                                 impl_->tls_policy.client_key_file);
    if (!material.empty()) {
        return impl_->fail(
            McpError::Enodata,
            "NODATA:" + material + ":CW_A23_TLS_DOWNGRADE (no plaintext fallback)");
    }
    const std::string ca_state =
        cyber::mcp_transport::tls_ca_state(impl_->tls_policy.ca_file);
    if (!ca_state.empty()) {
        return impl_->fail(
            McpError::Enodata,
            "NODATA:" + ca_state + ":CW_A23_TLS_DOWNGRADE (no plaintext fallback)");
    }
    return impl_->fail(
        McpError::Enodata,
        "NODATA:tls-not-implemented:CW_A23_TLS_DOWNGRADE (no plaintext fallback)");
}

bool McpClient::connect_uds(const std::string& path, std::string* err) {
    if (!impl_) return false;
    shutdown();
    impl_->transport = Transport::Uds;
    std::string local_err;
    std::string& out_err = err ? *err : local_err;
    if (path.empty()) {
        impl_->fail(McpError::Etransport, "uds path is empty");
        out_err = typed(impl_->last_error, impl_->last_error_message);
        return false;
    }
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) {
        impl_->fail(McpError::Etransport,
                    "uds path inaccessible: " + path + ": " + std::strerror(errno));
        out_err = typed(impl_->last_error, impl_->last_error_message);
        return false;
    }
    if (!S_ISSOCK(st.st_mode)) {
        impl_->fail(McpError::Etransport, "uds path is not a socket: " + path);
        out_err = typed(impl_->last_error, impl_->last_error_message);
        return false;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        impl_->fail(McpError::Eegress,
                    "uds socket is group/world writable (permission-gated transport): " + path);
        out_err = typed(impl_->last_error, impl_->last_error_message);
        return false;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path.size() >= sizeof(addr.sun_path)) {
        impl_->fail(McpError::Etransport, "uds path too long");
        out_err = typed(impl_->last_error, impl_->last_error_message);
        return false;
    }
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        impl_->fail(McpError::Etransport,
                    std::string("uds socket failed: ") + std::strerror(errno));
        out_err = typed(impl_->last_error, impl_->last_error_message);
        return false;
    }
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        const int saved = errno;
        ::close(fd);
        impl_->fail(McpError::Etransport,
                    std::string("uds fcntl failed: ") + std::strerror(saved));
        out_err = typed(impl_->last_error, impl_->last_error_message);
        return false;
    }
    int cr = ::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    if (cr != 0 && errno == EINPROGRESS) {
        const int64_t deadline = now_ms() + static_cast<int64_t>(impl_->timeout_ms);
        const int w = wait_fd(fd, POLLOUT, deadline);
        if (w == 1) {
            int so_err = 0;
            socklen_t len = sizeof so_err;
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) {
                cr = 0;
            }
        } else if (w == 0) {
            ::close(fd);
            impl_->fail(McpError::Etimeout, "uds connect timed out");
            out_err = typed(impl_->last_error, impl_->last_error_message);
            return false;
        }
    }
    if (cr != 0) {
        const int saved = errno;
        ::close(fd);
        impl_->fail(McpError::Etransport,
                    "uds connect failed: " + path + ": " + std::strerror(saved));
        out_err = typed(impl_->last_error, impl_->last_error_message);
        return false;
    }
    impl_->read_fd  = fd;
    impl_->write_fd = fd;
    impl_->uds_path = path;
    return true;
}

bool McpClient::connect_stream(int fd) {
    if (!impl_) return false;
    shutdown();
    if (fd < 0) return impl_->fail(McpError::Etransport, "invalid stream fd");
    if (!set_nonblocking_fd(fd)) {
        return impl_->fail(McpError::Etransport,
                           std::string("failed to set stream nonblocking: ") +
                               std::strerror(errno));
    }
    impl_->transport = Transport::Stdio;
    impl_->read_fd   = fd;
    impl_->write_fd  = fd;
    return true;
}

bool McpClient::initialize(std::string* err, const std::string& requested_version) {
    if (!impl_) return false;
    Impl& d = *impl_;
    std::string local_err;
    std::string& e = err ? *err : local_err;

    std::string params =
        "{\"protocolVersion\":" + json_quote(requested_version) +
        ",\"capabilities\":{},\"clientInfo\":{\"name\":" + json_quote(d.client_name) +
        ",\"version\":\"1.0.0\"}";
    if (!d.authority_id.empty()) {
        params += ",\"_meta\":{\"authority\":" + json_quote(d.authority_id) +
                  ",\"role\":" + json_quote(mcp_authority_role_name(d.authority_role)) + "}";
    }
    params += "}";

    std::string response;
    if (!d.exchange("initialize", params, response, e)) return false;

    size_t i = 0;
    skip_ws(response, i);
    if (i >= response.size() || response[i] != '{') {
        d.fail(McpError::Eprotocol, "initialize response is not a JSON object");
        e = typed(McpError::Eprotocol, d.last_error_message);
        return false;
    }

    /* id must match. */
    const Span id_span = find_field(response, 0, "id");
    if (id_span.valid) {
        std::string raw = response.substr(id_span.begin, id_span.end - id_span.begin);
        const size_t a = raw.find_first_not_of(" \t\r\n");
        if (a != std::string::npos) raw = raw.substr(a);
        if (raw != std::to_string(d.last_request_id.load())) {
            d.fail(McpError::Eprotocol, "initialize response id mismatch");
            e = typed(McpError::Eprotocol, d.last_error_message);
            return false;
        }
    }

    const Span err_span = find_field(response, 0, "error");
    if (err_span.valid) {
        std::string message;
        get_string_field(response, err_span, "message", message);
        const Span code_span = find_field(response, err_span.begin, "code");
        const std::string code =
            code_span.valid
                ? response.substr(code_span.begin, code_span.end - code_span.begin)
                : std::string();
        McpError kind = McpError::Eprotocol;
        if (code == "-32002") {
            const bool authorityish =
                message.find("authority") != std::string::npos ||
                message.find("Authority") != std::string::npos ||
                message.find("session") != std::string::npos ||
                message.find("Session") != std::string::npos ||
                message.find("lease") != std::string::npos;
            kind = authorityish ? McpError::Eauthority : McpError::Eauth;
        }
        d.fail(kind, "initialize refused: " + message);
        e = typed(kind, d.last_error_message);
        return false;
    }

    const Span result = find_field(response, 0, "result");
    if (!result.valid) {
        d.fail(McpError::Eprotocol, "initialize response missing result");
        e = typed(McpError::Eprotocol, d.last_error_message);
        return false;
    }
    std::string version;
    if (!get_string_field(response, result, "protocolVersion", version)) {
        d.fail(McpError::Eprotocol, "initialize result missing protocolVersion");
        e = typed(McpError::Eprotocol, d.last_error_message);
        return false;
    }

    /* Session and authority metadata (Plan 23 §2/§5).  Validate before the
     * handshake is declared successful; a second authority or wrong session
     * never silently downgrades to an unbound connection. */
    std::string got_session;
    std::string got_auth_id;
    std::string got_auth_role;
    const Span meta = find_field(response, result.begin, "_meta");
    if (meta.valid) {
        (void)get_string_field(response, meta, "session_id", got_session);
        const Span auth = find_field(response, meta.begin, "authority");
        if (auth.valid) {
            (void)get_string_field(response, auth, "id", got_auth_id);
            (void)get_string_field(response, auth, "role", got_auth_role);
        }
    }
    d.server_authority_id = got_auth_id;
    d.server_authority_role = got_auth_role;
    if (!got_session.empty()) {
        if (!d.expected_session.empty() && got_session != d.expected_session) {
            d.fail(McpError::Eauthority,
                   "session id mismatch: expected " + d.expected_session + ", got " +
                       got_session);
            e = typed(McpError::Eauthority, d.last_error_message);
            return false;
        }
        if (!d.session_id.empty() && d.session_id != got_session) {
            d.fail(McpError::Eauthority,
                   "session id changed at initialize (CW_A23_SECOND_AUTHORITY)");
            e = typed(McpError::Eauthority, d.last_error_message);
            return false;
        }
        d.session_id = got_session;
    } else if (!d.expected_session.empty()) {
        d.fail(McpError::Eauthority,
               "initialize result missing required session_id");
        e = typed(McpError::Eauthority, d.last_error_message);
        return false;
    } else if (!d.session_id.empty() && d.transport == Transport::Http) {
        /* HTTP header supplied the session; that is a valid binding. */
    }
    if (!d.expected_authority.empty() && got_auth_id != d.expected_authority) {
        d.fail(McpError::Eauthority,
               "authority mismatch: expected " + d.expected_authority + ", got " +
                   (got_auth_id.empty() ? std::string("<missing>") : got_auth_id));
        e = typed(McpError::Eauthority, d.last_error_message);
        return false;
    }
    if (!d.authority_id.empty()) {
        if (got_auth_id != d.authority_id || got_auth_role != "authority") {
            d.fail(McpError::Eauthority,
                   "second authority refused: declared " + d.authority_id + ", server " +
                       (got_auth_id.empty() ? std::string("<missing>") : got_auth_id) +
                       " role=" + (got_auth_role.empty() ? std::string("<missing>")
                                                         : got_auth_role));
            e = typed(McpError::Eauthority, d.last_error_message);
            return false;
        }
    }

    d.protocol_version = version;
    d.server_name.clear();
    const Span server_info = find_field(response, result.begin, "serverInfo");
    if (server_info.valid) get_string_field(response, server_info, "name", d.server_name);

    /* notifications/initialized: a notification, never a request. */
    const std::string note = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
    const int64_t deadline = now_ms() + static_cast<int64_t>(d.timeout_ms);
    if (d.transport == Transport::Http) {
        std::string ignored;
        McpError ee = McpError::None;
        std::string detail;
        if (!d.http_post(note, ignored, deadline, ee, detail)) {
            d.fail(ee, detail);
            e = typed(ee, detail);
            return false;
        }
    } else {
        McpError ee = McpError::None;
        std::string detail;
        if (!d.write_all(note + "\n", deadline, ee, detail)) {
            d.fail(ee, detail);
            e = typed(ee, detail);
            return false;
        }
    }
    d.initialized = true;
    d.last_error = McpError::None;
    d.last_error_message.clear();
    return true;
}

std::vector<McpTool> McpClient::list_tools(std::string* err) {
    std::vector<McpTool> tools;
    if (!impl_) return tools;
    Impl& d = *impl_;
    std::string local_err;
    std::string& e = err ? *err : local_err;

    std::string response;
    if (!d.exchange("tools/list", "{}", response, e)) return tools;

    const Span result = find_field(response, 0, "result");
    if (!result.valid) {
        const Span err_span = find_field(response, 0, "error");
        std::string message = "tools/list failed";
        if (err_span.valid) {
            std::string m;
            if (get_string_field(response, err_span, "message", m)) message = m;
        }
        d.fail(McpError::Eprotocol, message);
        e = typed(McpError::Eprotocol, message);
        return tools;
    }

    const Span arr = find_field(response, result.begin, "tools");
    if (!arr.valid) {
        d.fail(McpError::Eprotocol, "tools/list result missing tools array");
        e = typed(McpError::Eprotocol, d.last_error_message);
        return tools;
    }

    size_t i = arr.begin;
    skip_ws(response, i);
    if (i >= arr.end || response[i] != '[') {
        d.fail(McpError::Eprotocol, "tools is not an array");
        e = typed(McpError::Eprotocol, d.last_error_message);
        return tools;
    }
    ++i;
    skip_ws(response, i);
    if (i < arr.end && response[i] == ']') return tools;
    while (i < arr.end) {
        skip_ws(response, i);
        const size_t vb = i;
        if (!skip_value(response, i)) {
            d.fail(McpError::Eprotocol, "malformed tool entry");
            e = typed(McpError::Eprotocol, d.last_error_message);
            tools.clear();
            return tools;
        }
        const Span obj{vb, i, true};
        McpTool t;
        if (!get_string_field(response, obj, "name", t.name)) {
            d.fail(McpError::Eprotocol, "tool entry missing name");
            e = typed(McpError::Eprotocol, d.last_error_message);
            tools.clear();
            return tools;
        }
        get_string_field(response, obj, "description", t.description);
        const Span schema = find_field(response, obj.begin, "inputSchema");
        t.input_schema_json = schema.valid
            ? response.substr(schema.begin, schema.end - schema.begin)
            : std::string("{}");
        tools.push_back(std::move(t));
        skip_ws(response, i);
        if (i < arr.end && response[i] == ',') {
            ++i;
            continue;
        }
        if (i < arr.end && response[i] == ']') break;
        d.fail(McpError::Eprotocol, "malformed tools array");
        e = typed(McpError::Eprotocol, d.last_error_message);
        tools.clear();
        return tools;
    }
    d.last_error = McpError::None;
    d.last_error_message.clear();
    return tools;
}

McpResult McpClient::call_tool(const std::string& name, const std::string& args_json) {
    McpResult out;
    if (!impl_) {
        out.error_code    = mcp_error_name(McpError::Etransport);
        out.error_message = "client not constructed";
        return out;
    }
    Impl& d = *impl_;

    /* Session-bound calls (Plan 23 REQ-A23-05): when a session policy is
     * active a call never leaves the client without a matching session. */
    if (d.require_session_bound && d.session_id.empty()) {
        d.fail(McpError::Eauthority, "session not bound: initialize did not bind a session");
        out.error_code    = mcp_error_name(McpError::Eauthority);
        out.error_message = d.last_error_message;
        return out;
    }
    if (!d.expected_session.empty() && d.session_id != d.expected_session) {
        d.fail(McpError::Eauthority,
               "session mismatch: expected " + d.expected_session + ", bound " +
                   (d.session_id.empty() ? std::string("<none>") : d.session_id));
        out.error_code    = mcp_error_name(McpError::Eauthority);
        out.error_message = d.last_error_message;
        return out;
    }

    const std::string args = args_json.empty() ? std::string("{}") : args_json;
    if (!is_valid_json_object(args)) {
        d.fail(McpError::Eprotocol, "arguments must be a JSON object");
        out.error_code    = mcp_error_name(McpError::Eprotocol);
        out.error_message = d.last_error_message;
        return out;
    }

    std::string params = "{\"name\":" + json_quote(name) + ",\"arguments\":" + args;
    if (!d.session_id.empty() || !d.authority_id.empty()) {
        params += ",\"_meta\":{";
        bool comma = false;
        if (!d.session_id.empty()) {
            params += "\"session_id\":" + json_quote(d.session_id);
            comma = true;
        }
        if (!d.authority_id.empty()) {
            if (comma) params += ",";
            params += "\"authority\":" + json_quote(d.authority_id);
        }
        params += "}";
    }
    params += "}";
    std::string response;
    std::string err;
    if (!d.exchange("tools/call", params, response, err)) {
        out.error_code    = mcp_error_name(d.last_error);
        out.error_message = d.last_error_message;
        return out;
    }

    const Span err_span = find_field(response, 0, "error");
    if (err_span.valid) {
        const Span code = find_field(response, err_span.begin, "code");
        out.ok            = false;
        out.error_code    = code.valid
            ? response.substr(code.begin, code.end - code.begin)
            : std::string("-32603");
        get_string_field(response, err_span, "message", out.error_message);
        if (out.error_message.empty()) out.error_message = "tool call failed";
        d.last_error         = McpError::Etool;
        d.last_error_message = out.error_message;
        return out;
    }

    const Span result = find_field(response, 0, "result");
    if (!result.valid) {
        d.fail(McpError::Eprotocol, "tools/call response missing result and error");
        out.error_code    = mcp_error_name(McpError::Eprotocol);
        out.error_message = d.last_error_message;
        return out;
    }
    out.ok           = true;
    out.content_json = response.substr(result.begin, result.end - result.begin);
    d.last_error     = McpError::None;
    d.last_error_message.clear();
    return out;
}

bool McpClient::notify(const std::string& method, const std::string& params_json,
                       std::string* err) {
    if (!impl_) return false;
    Impl& d = *impl_;
    std::string local_err;
    std::string& e = err ? *err : local_err;
    if (!d.connected()) {
        d.fail(McpError::Etransport, "not connected");
        e = typed(McpError::Etransport, d.last_error_message);
        return false;
    }
    if (method.empty()) {
        d.fail(McpError::Eprotocol, "notification method is empty");
        e = typed(McpError::Eprotocol, d.last_error_message);
        return false;
    }
    for (const unsigned char c : method) {
        if (c < 0x20 || c == 0x7f) {
            d.fail(McpError::Eprotocol, "notification method contains control characters");
            e = typed(McpError::Eprotocol, d.last_error_message);
            return false;
        }
    }
    if (!params_json.empty()) {
        if (params_json.find('\n') != std::string::npos ||
            params_json.find('\r') != std::string::npos) {
            d.fail(McpError::Eprotocol, "notification params contain raw newline");
            e = typed(McpError::Eprotocol, d.last_error_message);
            return false;
        }
        size_t pi = 0;
        skip_ws(params_json, pi);
        if (!skip_value(params_json, pi)) {
            d.fail(McpError::Eprotocol, "notification params are not valid JSON");
            e = typed(McpError::Eprotocol, d.last_error_message);
            return false;
        }
        skip_ws(params_json, pi);
        if (pi != params_json.size()) {
            d.fail(McpError::Eprotocol, "trailing data in notification params");
            e = typed(McpError::Eprotocol, d.last_error_message);
            return false;
        }
    }
    std::string note = "{\"jsonrpc\":\"2.0\",\"method\":" + json_quote(method);
    if (!params_json.empty()) note += ",\"params\":" + params_json;
    note += "}";
    if (note.size() + 1 > d.max_request_bytes) {
        d.fail(McpError::Ebudget, "notification exceeds max_request_bytes");
        e = typed(McpError::Ebudget, d.last_error_message);
        return false;
    }
    const int64_t deadline = now_ms() + static_cast<int64_t>(d.timeout_ms);
    McpError ne = McpError::None;
    std::string detail;
    if (d.transport == Transport::Http) {
        std::string ignored;
        if (!d.http_post(note, ignored, deadline, ne, detail)) {
            d.fail(ne, detail);
            e = typed(ne, detail);
            return false;
        }
    } else {
        if (!d.write_all(note + "\n", deadline, ne, detail)) {
            d.fail(ne, detail);
            e = typed(ne, detail);
            return false;
        }
    }
    d.last_error = McpError::None;
    d.last_error_message.clear();
    return true;
}

bool McpClient::cancel_request(uint64_t request_id, const std::string& reason) {
    if (!impl_ || request_id == 0) return false;
    Impl& d = *impl_;
    if (d.inflight_id.load(std::memory_order_relaxed) == request_id) {
        {
            std::lock_guard<std::mutex> lk(d.cancel_mu);
            d.cancel_reason = reason.empty() ? std::string("client-cancelled") : reason;
        }
        d.cancel_flag.store(true, std::memory_order_relaxed);
        return true;
    }
    const std::string params =
        "{\"requestId\":" + std::to_string(request_id) + ",\"reason\":" +
        json_quote(reason.empty() ? std::string("client-cancelled") : reason) + "}";
    return notify("notifications/cancelled", params, nullptr);
}

void McpClient::request_cancel() {
    if (!impl_) return;
    Impl& d = *impl_;
    const uint64_t id = d.inflight_id.load(std::memory_order_relaxed);
    if (id == 0) return;
    {
        std::lock_guard<std::mutex> lk(d.cancel_mu);
        d.cancel_reason = "client-cancelled";
    }
    d.cancel_flag.store(true, std::memory_order_relaxed);
}

uint64_t McpClient::last_request_id() const noexcept {
    return impl_ ? impl_->last_request_id.load(std::memory_order_relaxed) : 0;
}

void McpClient::shutdown() {
    if (!impl_) return;
    Impl& d = *impl_;

    if (d.child_pid > 0) {
        /* Close stdin first: EOF is the polite shutdown signal. */
        if (d.write_fd >= 0) {
            ::close(d.write_fd);
            d.write_fd = -1;
        }
        bool reaped = false;
        for (int i = 0; i < 200 && !reaped; ++i) {
            int status = 0;
            const pid_t r = ::waitpid(d.child_pid, &status, WNOHANG);
            if (r == d.child_pid || (r < 0 && errno == ECHILD)) {
                reaped = true;
                break;
            }
            if (r < 0 && errno != EINTR) {
                reaped = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        if (!reaped) {
            ::kill(d.child_pid, SIGTERM);
            for (int i = 0; i < 100 && !reaped; ++i) {
                int status = 0;
                const pid_t r = ::waitpid(d.child_pid, &status, WNOHANG);
                if (r == d.child_pid || (r < 0 && errno == ECHILD)) {
                    reaped = true;
                    break;
                }
                if (r < 0 && errno != EINTR) {
                    reaped = true;
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        }
        if (!reaped) {
            ::kill(d.child_pid, SIGKILL);
            ::waitpid(d.child_pid, nullptr, 0);
        }
        d.child_pid = -1;
        if (d.read_fd >= 0) {
            ::close(d.read_fd);
            d.read_fd = -1;
        }
    } else {
        const int r = d.read_fd;
        const int w = d.write_fd;
        d.read_fd  = -1;
        d.write_fd = -1;
        if (w >= 0) ::close(w);
        if (r >= 0 && r != w) ::close(r);
    }

    d.rx_buf.clear();
    d.session_id.clear();
    d.protocol_version.clear();
    d.server_name.clear();
    d.server_authority_id.clear();
    d.server_authority_role.clear();
    d.http_host.clear();
    d.uds_path.clear();
    d.http_port = 0;
    d.http_need_reconnect = false;
    d.initialized = false;
    d.last_error = McpError::None;
    d.last_error_message.clear();
    d.inflight_id.store(0, std::memory_order_relaxed);
    d.cancel_flag.store(false, std::memory_order_relaxed);
    d.cancelled_request_id = 0;
}

McpClient::Transport McpClient::transport() const noexcept {
    return impl_ ? impl_->transport : Transport::Stdio;
}

bool McpClient::connected() const noexcept {
    return impl_ && impl_->connected();
}

const std::string& McpClient::protocol_version() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->protocol_version : empty;
}

const std::string& McpClient::server_name() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->server_name : empty;
}

McpError McpClient::last_error() const noexcept {
    return impl_ ? impl_->last_error : McpError::None;
}

const std::string& McpClient::last_error_message() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->last_error_message : empty;
}

} // namespace cyber::mcp_client
