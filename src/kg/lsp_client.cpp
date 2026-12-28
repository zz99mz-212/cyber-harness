#include "cyber/lsp_client.hpp"

#include "cyber/child_env.hpp"
#include "cyber/sandbox.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#if defined(__linux__)
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h> /* CLONE_NEW* namespace flags */
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#include <map>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <system_error>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace cyber::kg {

const char* lsp_error_name(LspError err) noexcept {
    switch (err) {
        case LspError::None:       return "None";
        case LspError::Etransport: return "Etransport";
        case LspError::Etimeout:   return "Etimeout";
        case LspError::Eprotocol:  return "Eprotocol";
        case LspError::Eserver:    return "Eserver";
    }
    return "Etransport";
}

namespace {

int64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

/* Seccomp network + namespace confinement for a spawned language server.
 *
 * This mirrors the rule set owned by the sandbox subsystem
 * (src/sandbox/landlock_sandbox.cpp: append_prologue,
 * append_unix_only_socket_rule, append_clone_rule and the bind/connect deny in
 * denylisted_syscalls).  The sandbox's BPF builder is file-local, so the rules
 * are duplicated here rather than linked; the contract they implement is the
 * one documented in include/cyber/sandbox.hpp.  Keep the two in sync.
 *
 * End state:
 *  - arch != x86_64                 -> KILL_PROCESS
 *  - socket()/socketpair()          -> AF_UNIX only; AF_INET, AF_INET6,
 *                                      AF_PACKET, AF_NETLINK and every other
 *                                      family return EPERM
 *  - bind(), connect()              -> EPERM
 *  - clone() with a namespace flag  -> EPERM (clone3 -> ENOSYS so libc falls
 *    (NEWNS/USER/NET/PID/UTS/IPC/CGROUP)  back to clone where flags are visible)
 *  - everything else                -> allowed (an LSP server needs a broad
 *                                      syscall set, so this is a denylist)
 */
#if defined(__linux__)

constexpr uint32_t kLspErrnoEperm  = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
constexpr uint32_t kLspErrnoEnosys = SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA);

struct LspBpfProgram {
    std::array<sock_filter, 64> insns{};
    size_t                     len = 0;

    constexpr void stmt(uint16_t code, uint32_t k) noexcept {
        insns[len++] = sock_filter{code, 0, 0, k};
    }
    constexpr void jump(uint16_t code, uint32_t k, uint8_t jt, uint8_t jf) noexcept {
        insns[len++] = sock_filter{code, jt, jf, k};
    }
    constexpr void allow() noexcept { stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW); }
    constexpr void deny() noexcept { stmt(BPF_RET | BPF_K, kLspErrnoEperm); }

    /* socket(domain, ...) / socketpair(domain, ...): AF_UNIX only. */
    constexpr void unix_only_socket(int nr) noexcept {
        const size_t j = len;
        jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(nr), 0, 0);
        stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args));
        jump(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 1, 0);
        deny();
        allow();
        insns[j].jf = static_cast<uint8_t>(len - (j + 1));
    }

    constexpr void deny_syscall(int nr) noexcept {
        jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(nr), 0, 1);
        deny();
    }

    constexpr void clone_namespace_guard() noexcept {
#ifdef __NR_clone3
        jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(__NR_clone3), 0, 1);
        stmt(BPF_RET | BPF_K, kLspErrnoEnosys);
#endif
        constexpr uint32_t kNamespaceMask =
            CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID |
            CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP;
        const size_t j = len;
        jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(__NR_clone), 0, 0);
        stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args));
        stmt(BPF_ALU | BPF_AND | BPF_K, kNamespaceMask);
        jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1);
        allow();
        deny();
        insns[j].jf = static_cast<uint8_t>(len - (j + 1));
    }
};

constexpr LspBpfProgram build_lsp_filter() noexcept {
    LspBpfProgram p;
    /* Arch guard: a foreign ABI never runs under this filter. */
    p.stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    p.jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    p.stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    p.stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

    p.unix_only_socket(__NR_socket);
#ifdef __NR_socketpair
    p.unix_only_socket(__NR_socketpair);
#endif
    p.deny_syscall(__NR_bind);
    p.deny_syscall(__NR_connect);
    p.clone_namespace_guard();
    p.allow();
    return p;
}

constexpr LspBpfProgram kLspFilter = build_lsp_filter();

int install_lsp_net_filter() noexcept {
    sock_fprog prog{};
    prog.len    = static_cast<unsigned short>(kLspFilter.len);
    prog.filter = const_cast<sock_filter*>(kLspFilter.insns.data());
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -errno;
    if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -errno;
    return 0;
}

#else /* non-Linux: no seccomp/Landlock path exists here. */

/* Typed NODATA, never a silent "confined": the caller reports -ENOTSUP through
 * take_spawn_errno() and must not claim the child was confined. */
int install_lsp_net_filter() noexcept { return -ENOTSUP; }

#endif

int join_cgroup(const std::string& procs) noexcept {
    if (procs.empty()) return 0;
    const int fd = ::open(procs.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    const ssize_t n = ::write(fd, "0", 1);
    const int err = (n == 1) ? 0 : -errno;
    ::close(fd);
    return err;
}

/* =========================================================================
 * Minimal dependency-free JSON DOM.  Only what an LSP response needs:
 * objects, arrays, strings, numbers, booleans and null.
 * ========================================================================= */

struct Json {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type        type    = Type::Null;
    bool        boolean = false;
    std::string text; /* string value, or the raw number literal */
    std::vector<Json> items;
    std::vector<std::pair<std::string, Json>> members;

    const Json* find(std::string_view key) const {
        if (type != Type::Object) return nullptr;
        for (const auto& m : members) {
            if (m.first == key) return &m.second;
        }
        return nullptr;
    }

    bool is_null() const noexcept { return type == Type::Null; }

    bool as_u64(uint64_t& out) const {
        if (type != Type::Number || text.empty()) return false;
        uint64_t value = 0;
        const char* first = text.data();
        const char* last  = text.data() + text.size();
        const auto  rc    = std::from_chars(first, last, value);
        if (rc.ec != std::errc() || rc.ptr != last) return false;
        out = value;
        return true;
    }

    int64_t as_i64() const {
        if (type != Type::Number || text.empty()) return 0;
        int64_t value = 0;
        const char* first = text.data();
        const char* last  = text.data() + text.size();
        const auto  rc    = std::from_chars(first, last, value);
        return rc.ec == std::errc() && rc.ptr == last ? value : 0;
    }
};

void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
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

int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

class JsonParser {
public:
    explicit JsonParser(std::string_view text) : s_(text) {}

    bool parse(Json& out) {
        skip_ws();
        if (!value(out, 0)) return false;
        skip_ws();
        return i_ == s_.size();
    }

private:
    void skip_ws() {
        while (i_ < s_.size()) {
            const char c = s_[i_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++i_;
            } else {
                break;
            }
        }
    }

    bool literal(std::string_view word) {
        if (s_.substr(i_, word.size()) != word) return false;
        i_ += word.size();
        return true;
    }

    bool value(Json& out, int depth) {
        if (depth > 64) return false;
        skip_ws();
        if (i_ >= s_.size()) return false;
        switch (s_[i_]) {
            case '{': return object(out, depth);
            case '[': return array(out, depth);
            case '"':
                out.type = Json::Type::String;
                return string(out.text);
            case 't':
                if (!literal("true")) return false;
                out.type    = Json::Type::Bool;
                out.boolean = true;
                return true;
            case 'f':
                if (!literal("false")) return false;
                out.type    = Json::Type::Bool;
                out.boolean = false;
                return true;
            case 'n':
                if (!literal("null")) return false;
                out.type = Json::Type::Null;
                return true;
            default: return number(out);
        }
    }

    bool object(Json& out, int depth) {
        out.type = Json::Type::Object;
        ++i_; /* '{' */
        skip_ws();
        if (i_ < s_.size() && s_[i_] == '}') {
            ++i_;
            return true;
        }
        for (;;) {
            skip_ws();
            std::string key;
            if (!string(key)) return false;
            skip_ws();
            if (i_ >= s_.size() || s_[i_] != ':') return false;
            ++i_;
            Json member;
            if (!value(member, depth + 1)) return false;
            out.members.emplace_back(std::move(key), std::move(member));
            skip_ws();
            if (i_ >= s_.size()) return false;
            if (s_[i_] == ',') {
                ++i_;
                continue;
            }
            if (s_[i_] == '}') {
                ++i_;
                return true;
            }
            return false;
        }
    }

    bool array(Json& out, int depth) {
        out.type = Json::Type::Array;
        ++i_; /* '[' */
        skip_ws();
        if (i_ < s_.size() && s_[i_] == ']') {
            ++i_;
            return true;
        }
        for (;;) {
            Json item;
            if (!value(item, depth + 1)) return false;
            out.items.push_back(std::move(item));
            skip_ws();
            if (i_ >= s_.size()) return false;
            if (s_[i_] == ',') {
                ++i_;
                continue;
            }
            if (s_[i_] == ']') {
                ++i_;
                return true;
            }
            return false;
        }
    }

    bool string(std::string& out) {
        if (i_ >= s_.size() || s_[i_] != '"') return false;
        ++i_;
        while (i_ < s_.size()) {
            const unsigned char c = static_cast<unsigned char>(s_[i_++]);
            if (c == '"') return true;
            if (c < 0x20) return false;
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (i_ >= s_.size()) return false;
            const char esc = s_[i_++];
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
                    uint32_t cp = 0;
                    if (!hex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        /* Surrogate pair: \uD8xx\uDCxx. */
                        if (i_ + 1 >= s_.size() || s_[i_] != '\\' || s_[i_ + 1] != 'u') {
                            return false;
                        }
                        i_ += 2;
                        uint32_t lo = 0;
                        if (!hex4(lo) || lo < 0xDC00 || lo > 0xDFFF) return false;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        return false;
                    }
                    append_utf8(out, cp);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    bool hex4(uint32_t& out) {
        if (i_ + 4 > s_.size()) return false;
        uint32_t cp = 0;
        for (int k = 0; k < 4; ++k) {
            const int h = hex_val(s_[i_ + static_cast<size_t>(k)]);
            if (h < 0) return false;
            cp = (cp << 4) | static_cast<uint32_t>(h);
        }
        i_ += 4;
        out = cp;
        return true;
    }

    bool number(Json& out) {
        const size_t start = i_;
        if (i_ < s_.size() && s_[i_] == '-') ++i_;
        if (i_ >= s_.size()) return false;
        if (s_[i_] == '0') {
            ++i_;
        } else if (s_[i_] >= '1' && s_[i_] <= '9') {
            while (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9') ++i_;
        } else {
            return false;
        }
        if (i_ < s_.size() && s_[i_] == '.') {
            ++i_;
            if (i_ >= s_.size() || s_[i_] < '0' || s_[i_] > '9') return false;
            while (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9') ++i_;
        }
        if (i_ < s_.size() && (s_[i_] == 'e' || s_[i_] == 'E')) {
            ++i_;
            if (i_ < s_.size() && (s_[i_] == '+' || s_[i_] == '-')) ++i_;
            if (i_ >= s_.size() || s_[i_] < '0' || s_[i_] > '9') return false;
            while (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9') ++i_;
        }
        out.type = Json::Type::Number;
        out.text = std::string(s_.substr(start, i_ - start));
        return true;
    }

    std::string_view s_;
    size_t           i_ = 0;
};

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (const unsigned char c : s) {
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
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string json_quote(std::string_view s) {
    return "\"" + json_escape(s) + "\"";
}

/* Id as JSON: numbers are copied verbatim, strings are quoted. */
std::string id_json(const Json& id) {
    if (id.type == Json::Type::String) return json_quote(id.text);
    if (id.type == Json::Type::Number) return id.text;
    return "null";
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

bool header_name_equals(std::string_view line, std::string_view name) {
    if (line.size() < name.size()) return false;
    for (size_t i = 0; i < name.size(); ++i) {
        char a = line[i];
        char b = name[i];
        if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
        s.remove_suffix(1);
    }
    return s;
}

} // namespace

int harden_child(const LspSpawnPolicy& policy) noexcept {
    if (policy.address_space_bytes != 0) {
        rlimit lim{};
        lim.rlim_cur = static_cast<rlim_t>(policy.address_space_bytes);
        lim.rlim_max = static_cast<rlim_t>(policy.address_space_bytes);
        if (::setrlimit(RLIMIT_AS, &lim) != 0) return -errno;
    }
    if (policy.cpu_seconds != 0) {
        rlimit lim{};
        lim.rlim_cur = static_cast<rlim_t>(policy.cpu_seconds);
        lim.rlim_max = static_cast<rlim_t>(policy.cpu_seconds + 1);
        if (::setrlimit(RLIMIT_CPU, &lim) != 0) return -errno;
    }
    if (const int rc = join_cgroup(policy.cgroup_procs); rc != 0) return rc;

    if (policy.sandbox) {
        cyber::sandbox::LandlockPolicy ll;
        ll.read_only_paths  = policy.read_only_paths;
        ll.read_write_paths = policy.read_write_paths;
        ll.block_network    = policy.block_network;
        ll.enforce_abi6_scope = true;
        ll.allow_ro_fallback_on_enosys = false;
        const int rc = cyber::sandbox::apply_landlock_self(ll, nullptr);
        if (rc != 0) return rc;
    }
    if (policy.deny_inet_sockets) {
        const int rc = install_lsp_net_filter();
        if (rc != 0) return rc;
    }
    return 0;
}

/* =========================================================================
 * Client implementation
 * ========================================================================= */

struct LspClient::Impl {
    struct Pending {
        bool        is_error = false;
        int         code     = 0;
        std::string message;
        Json        result;
    };

    int   read_fd   = -1;
    int   write_fd  = -1;
    int   report_fd = -1; /* child hardening report; CLOEXEC on exec */
    pid_t child_pid = -1;

    LspSpawnPolicy spawn_policy;

    uint32_t timeout_ms         = 30000;
    size_t   max_message_bytes  = 16u * 1024u * 1024u;

    uint64_t next_id     = 1;
    bool     initialized = false;

    std::string                    rx_buf;
    std::map<uint64_t, Pending>     pending;

    LspError    last_error = LspError::None;
    std::string last_error_message;

    bool fail(LspError e, std::string detail) {
        last_error         = e;
        last_error_message = std::move(detail);
        return false;
    }

    bool connected() const noexcept { return read_fd >= 0; }

    ssize_t read_some(char* buf, size_t cap, int64_t deadline, LspError& e,
                      std::string& detail) {
        for (;;) {
            const int w = wait_fd(read_fd, POLLIN, deadline);
            if (w == 0) {
                e      = LspError::Etimeout;
                detail = "read timed out";
                return -2;
            }
            if (w < 0) {
                e      = LspError::Etransport;
                detail = "poll failed on read";
                return -1;
            }
            const ssize_t n = ::read(read_fd, buf, cap);
            if (n >= 0) return n;
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            e      = LspError::Etransport;
            detail = std::string("read failed: ") + std::strerror(errno);
            return -1;
        }
    }

    bool write_all(std::string_view data, int64_t deadline, LspError& e,
                   std::string& detail) {
        size_t off = 0;
        while (off < data.size()) {
            const int w = wait_fd(write_fd, POLLOUT, deadline);
            if (w == 0) {
                e      = LspError::Etimeout;
                detail = "write timed out";
                return false;
            }
            if (w < 0) {
                e      = LspError::Etransport;
                detail = "poll failed on write";
                return false;
            }
            const ssize_t n =
                write_no_sigpipe(write_fd, data.data() + off, data.size() - off);
            if (n > 0) {
                off += static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                continue;
            }
            e      = LspError::Etransport;
            detail = std::string("write failed: ") + std::strerror(errno);
            return false;
        }
        return true;
    }

    bool send_message(std::string_view body, int64_t deadline, LspError& e,
                      std::string& detail) {
        if (body.size() > max_message_bytes) {
            e      = LspError::Eprotocol;
            detail = "outbound message exceeds max_message_bytes";
            return false;
        }
        std::string frame = "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";
        frame.append(body);
        return write_all(frame, deadline, e, detail);
    }

    bool read_message(std::string& body, int64_t deadline, LspError& e,
                      std::string& detail) {
        constexpr size_t kHeaderCap = 64u * 1024u;
        for (;;) {
            size_t header_end = std::string::npos;
            size_t sep_len    = 0;
            size_t p          = rx_buf.find("\r\n\r\n");
            if (p != std::string::npos) {
                header_end = p;
                sep_len    = 4;
            } else {
                p = rx_buf.find("\n\n");
                if (p != std::string::npos) {
                    header_end = p;
                    sep_len    = 2;
                }
            }

            if (header_end != std::string::npos) {
                bool     have_length = false;
                uint64_t content_length = 0;
                std::string_view headers(rx_buf.data(), header_end);
                size_t line_start = 0;
                while (line_start <= headers.size()) {
                    const size_t nl = headers.find('\n', line_start);
                    const size_t end =
                        nl == std::string_view::npos ? headers.size() : nl;
                    std::string_view line = headers.substr(line_start, end - line_start);
                    const size_t colon = line.find(':');
                    if (colon != std::string_view::npos &&
                        header_name_equals(line.substr(0, colon), "content-length")) {
                        const std::string_view value = trim(line.substr(colon + 1));
                        uint64_t parsed = 0;
                        const auto rc = std::from_chars(
                            value.data(), value.data() + value.size(), parsed);
                        if (value.empty() || rc.ec != std::errc() ||
                            rc.ptr != value.data() + value.size()) {
                            e      = LspError::Eprotocol;
                            detail = "invalid Content-Length";
                            return false;
                        }
                        if (have_length && parsed != content_length) {
                            e      = LspError::Eprotocol;
                            detail = "conflicting Content-Length headers";
                            return false;
                        }
                        content_length = parsed;
                        have_length    = true;
                    }
                    if (nl == std::string_view::npos) break;
                    line_start = nl + 1;
                }

                if (!have_length) {
                    e      = LspError::Eprotocol;
                    detail = "missing Content-Length header";
                    return false;
                }
                if (content_length > max_message_bytes) {
                    e      = LspError::Eprotocol;
                    detail = "declared message of " + std::to_string(content_length) +
                             " bytes exceeds max_message_bytes " +
                             std::to_string(max_message_bytes);
                    return false;
                }
                const size_t total = header_end + sep_len + static_cast<size_t>(content_length);
                if (rx_buf.size() >= total) {
                    body = rx_buf.substr(header_end + sep_len,
                                         static_cast<size_t>(content_length));
                    rx_buf.erase(0, total);
                    return true;
                }
            } else if (rx_buf.size() > kHeaderCap) {
                e      = LspError::Eprotocol;
                detail = "message header exceeds 64 KiB";
                return false;
            }

            char          tmp[65536];
            const ssize_t n = read_some(tmp, sizeof tmp, deadline, e, detail);
            if (n < 0) return false; /* timeout (-2) or error (-1) already typed */
            if (n == 0) {
                e      = LspError::Etransport;
                detail = "LSP server closed the stream";
                return false;
            }
            rx_buf.append(tmp, static_cast<size_t>(n));
            if (rx_buf.size() > max_message_bytes + kHeaderCap) {
                e      = LspError::Eprotocol;
                detail = "buffered message exceeds the configured bound";
                return false;
            }
        }
    }

    bool send_notification(std::string_view method, std::string_view params,
                           LspError& e, std::string& detail) {
        const std::string body = "{\"jsonrpc\":\"2.0\",\"method\":" +
                                 json_quote(method) + ",\"params\":" +
                                 std::string(params) + "}";
        return send_message(body, now_ms() + timeout_ms, e, detail);
    }

    bool request(std::string_view method, std::string_view params, Json& result,
                 LspError& e, std::string& detail) {
        const uint64_t    id = next_id++;
        const std::string body =
            "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
            ",\"method\":" + json_quote(method) + ",\"params\":" +
            std::string(params) + "}";
        const int64_t deadline = now_ms() + static_cast<int64_t>(timeout_ms);
        if (!send_message(body, deadline, e, detail)) return false;

        for (;;) {
            const auto it = pending.find(id);
            if (it != pending.end()) {
                Pending p = std::move(it->second);
                pending.erase(it);
                if (p.is_error) {
                    e      = LspError::Eserver;
                    detail = "server error " + std::to_string(p.code) + ": " + p.message;
                    return false;
                }
                result = std::move(p.result);
                return true;
            }

            std::string msg;
            if (!read_message(msg, deadline, e, detail)) return false;

            Json root;
            JsonParser parser(msg);
            if (!parser.parse(root) || root.type != Json::Type::Object) {
                e      = LspError::Eprotocol;
                detail = "malformed JSON-RPC message";
                return false;
            }

            const Json* idv     = root.find("id");
            const Json* methodv = root.find("method");
            if (methodv != nullptr && methodv->type == Json::Type::String) {
                /* Server -> client request or notification.  Reply null to a
                 * request so the stream stays in sync; ignore notifications. */
                if (idv != nullptr) {
                    const std::string reply =
                        "{\"jsonrpc\":\"2.0\",\"id\":" + id_json(*idv) +
                        ",\"result\":null}";
                    if (!send_message(reply, deadline, e, detail)) return false;
                }
                continue;
            }

            if (idv == nullptr) {
                e      = LspError::Eprotocol;
                detail = "response without id";
                return false;
            }
            uint64_t rid = 0;
            if (!idv->as_u64(rid)) {
                e      = LspError::Eprotocol;
                detail = "non-integer response id";
                return false;
            }

            Pending p;
            if (const Json* errv = root.find("error")) {
                p.is_error = true;
                if (const Json* code = errv->find("code")) p.code = static_cast<int>(code->as_i64());
                if (const Json* m = errv->find("message"); m != nullptr && m->type == Json::Type::String) {
                    p.message = m->text;
                }
            } else if (const Json* res = root.find("result")) {
                p.result = *res;
            } else {
                e      = LspError::Eprotocol;
                detail = "response has neither result nor error";
                return false;
            }
            pending.emplace(rid, std::move(p));
        }
    }
};

namespace {

bool add_location(const Json& value, std::vector<LspLocation>& out, LspError& e,
                  std::string& detail) {
    if (value.is_null()) return true;
    if (value.type == Json::Type::Array) {
        for (const auto& item : value.items) {
            if (!add_location(item, out, e, detail)) return false;
        }
        return true;
    }
    if (value.type != Json::Type::Object) {
        e      = LspError::Eprotocol;
        detail = "location is not an object";
        return false;
    }

    const Json* uri   = value.find("uri");
    const Json* range = value.find("range");
    if (uri == nullptr && value.find("targetUri") != nullptr) {
        uri   = value.find("targetUri");
        range = value.find("targetSelectionRange");
        if (range == nullptr) range = value.find("targetRange");
    }
    if (uri == nullptr || uri->type != Json::Type::String) {
        e      = LspError::Eprotocol;
        detail = "location missing uri";
        return false;
    }
    if (range == nullptr) {
        e      = LspError::Eprotocol;
        detail = "location missing range";
        return false;
    }
    const Json* start = range->find("start");
    if (start == nullptr) {
        e      = LspError::Eprotocol;
        detail = "range missing start";
        return false;
    }
    const Json* line = start->find("line");
    const Json* ch   = start->find("character");
    uint64_t    l    = 0;
    uint64_t    c    = 0;
    if (line == nullptr || ch == nullptr || !line->as_u64(l) || !ch->as_u64(c) ||
        l > UINT32_MAX || c > UINT32_MAX) {
        e      = LspError::Eprotocol;
        detail = "invalid location position";
        return false;
    }
    out.push_back(LspLocation{uri->text, static_cast<uint32_t>(l),
                              static_cast<uint32_t>(c)});
    return true;
}

std::string error_string(LspError e, const std::string& detail) {
    return std::string(lsp_error_name(e)) + ": " + detail;
}

bool read_position(const Json& range, uint32_t& line, uint32_t& character) {
    const Json* start = range.find("start");
    if (start == nullptr) return false;
    const Json* l = start->find("line");
    const Json* c = start->find("character");
    uint64_t    lv = 0;
    uint64_t    cv = 0;
    if (l == nullptr || c == nullptr || !l->as_u64(lv) || !c->as_u64(cv) ||
        lv > UINT32_MAX || cv > UINT32_MAX) {
        return false;
    }
    line      = static_cast<uint32_t>(lv);
    character = static_cast<uint32_t>(cv);
    return true;
}

bool add_document_symbols(const Json& value, std::vector<LspDocumentSymbol>& out) {
    if (value.type == Json::Type::Array) {
        for (const auto& item : value.items) {
            if (!add_document_symbols(item, out)) return false;
        }
        return true;
    }
    if (value.type != Json::Type::Object) return false;

    const Json* name = value.find("name");
    const Json* kind = value.find("kind");
    if (name == nullptr || name->type != Json::Type::String || kind == nullptr) {
        return false;
    }
    uint64_t kind_value = 0;
    if (!kind->as_u64(kind_value)) return false;

    /* DocumentSymbol carries range/selectionRange; SymbolInformation carries
     * location.range instead.  Accept both shapes. */
    const Json* range      = value.find("range");
    const Json* selection  = value.find("selectionRange");
    if (range == nullptr) {
        const Json* location = value.find("location");
        if (location == nullptr) return false;
        range     = location->find("range");
        selection = range;
    }
    if (range == nullptr || selection == nullptr) return false;

    LspDocumentSymbol sym;
    sym.name = name->text;
    sym.kind = static_cast<uint32_t>(kind_value);
    if (!read_position(*range, sym.start_line, sym.start_character)) return false;
    if (!read_position(*selection, sym.selection_start_line,
                       sym.selection_start_character)) {
        return false;
    }
    const Json* end = range->find("end");
    if (end != nullptr) {
        const Json* el = end->find("line");
        const Json* ec = end->find("character");
        uint64_t    elv = 0;
        uint64_t    ecv = 0;
        if (el != nullptr && ec != nullptr && el->as_u64(elv) && ec->as_u64(ecv) &&
            elv <= UINT32_MAX && ecv <= UINT32_MAX) {
            sym.end_line      = static_cast<uint32_t>(elv);
            sym.end_character = static_cast<uint32_t>(ecv);
        }
    }
    out.push_back(std::move(sym));

    const Json* children = value.find("children");
    if (children != nullptr && !add_document_symbols(*children, out)) return false;
    return true;
}

void append_hover_contents(const Json& contents, std::string& out, bool& ok) {
    if (contents.type == Json::Type::String) {
        if (!out.empty()) out.push_back('\n');
        out += contents.text;
        return;
    }
    if (contents.type == Json::Type::Array) {
        for (const auto& item : contents.items) append_hover_contents(item, out, ok);
        return;
    }
    if (contents.type == Json::Type::Object) {
        if (const Json* value = contents.find("value");
            value != nullptr && value->type == Json::Type::String) {
            if (!out.empty()) out.push_back('\n');
            out += value->text;
            return;
        }
        if (const Json* text = contents.find("text");
            text != nullptr && text->type == Json::Type::String) {
            if (!out.empty()) out.push_back('\n');
            out += text->text;
            return;
        }
        ok = false;
        return;
    }
    if (contents.is_null()) return;
    ok = false;
}

bool parse_hover(const Json& result, LspHover& out) {
    if (result.type != Json::Type::Object) return false;
    const Json* contents = result.find("contents");
    if (contents == nullptr) return false;
    bool ok = true;
    append_hover_contents(*contents, out.text, ok);
    if (!ok) return false;
    if (const Json* range = result.find("range");
        range != nullptr && range->type == Json::Type::Object) {
        if (read_position(*range, out.start_line, out.start_character)) {
            const Json* end = range->find("end");
            if (end != nullptr) {
                uint64_t el = 0, ec = 0;
                const Json* elv = end->find("line");
                const Json* ecv = end->find("character");
                if (elv != nullptr && ecv != nullptr && elv->as_u64(el) &&
                    ecv->as_u64(ec) && el <= UINT32_MAX && ec <= UINT32_MAX) {
                    out.end_line = static_cast<uint32_t>(el);
                    out.end_character = static_cast<uint32_t>(ec);
                }
            }
            out.has_range = true;
        }
    }
    return !out.text.empty();
}

} // namespace

LspClient::LspClient() : impl_(std::make_unique<Impl>()) {}

LspClient::~LspClient() {
    if (impl_) shutdown();
}

LspClient::LspClient(LspClient&&) noexcept = default;

LspClient& LspClient::operator=(LspClient&& other) noexcept {
    if (this != &other) {
        if (impl_) shutdown();
        impl_ = std::move(other.impl_);
    }
    return *this;
}

void LspClient::set_timeout_ms(uint32_t ms) noexcept {
    if (impl_) impl_->timeout_ms = ms;
}

uint32_t LspClient::timeout_ms() const noexcept {
    return impl_ ? impl_->timeout_ms : 0;
}

void LspClient::set_max_message_bytes(size_t bytes) noexcept {
    if (impl_) impl_->max_message_bytes = bytes;
}

size_t LspClient::max_message_bytes() const noexcept {
    return impl_ ? impl_->max_message_bytes : 0;
}

void LspClient::set_spawn_policy(const LspSpawnPolicy& policy) {
    if (impl_) impl_->spawn_policy = policy;
}

LspSpawnPolicy LspClient::spawn_policy() const {
    return impl_ ? impl_->spawn_policy : LspSpawnPolicy{};
}

int LspClient::take_spawn_errno() {
    if (!impl_ || impl_->report_fd < 0) return 0;
    int err = 0;
    const ssize_t n = ::read(impl_->report_fd, &err, sizeof err);
    if (n != static_cast<ssize_t>(sizeof err)) return 0; /* EOF: exec succeeded */
    return err;
}

int LspClient::child_pid() const noexcept {
    return impl_ ? impl_->child_pid : -1;
}

bool LspClient::connect_stdio(const std::string& program,
                              const std::vector<std::string>& args) {
    if (!impl_) return false;
    shutdown();
    Impl& d = *impl_;

    int in_pipe[2]  = {-1, -1};
    int out_pipe[2] = {-1, -1};
    int rep_pipe[2] = {-1, -1};
    if (::pipe2(in_pipe, O_CLOEXEC) != 0) {
        return d.fail(LspError::Etransport,
                      std::string("pipe2 failed: ") + std::strerror(errno));
    }
    if (::pipe2(out_pipe, O_CLOEXEC) != 0) {
        const int saved = errno;
        ::close(in_pipe[0]);
        ::close(in_pipe[1]);
        return d.fail(LspError::Etransport,
                      std::string("pipe2 failed: ") + std::strerror(saved));
    }
    if (::pipe2(rep_pipe, O_CLOEXEC) != 0) {
        const int saved = errno;
        ::close(in_pipe[0]);
        ::close(in_pipe[1]);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        return d.fail(LspError::Etransport,
                      std::string("pipe2 failed: ") + std::strerror(saved));
    }

    /* argv and envp are built before spawning so the spawn path only makes
     * async-signal-safe calls (dup2/close/execve). */
    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    argv.push_back(const_cast<char*>(program.c_str()));
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    std::vector<std::string> env_storage;
    for (char** e = environ; e != nullptr && *e != nullptr; ++e) {
        const std::string_view entry(*e);
        /* Zero-trust: inherited SKIP_* escape hatches are never passed on.
         * A policy.env entry below is an explicit, in-code opt-in. */
        if (cyber::childenv::is_stripped(entry)) continue;
        const size_t eq = entry.find('=');
        const std::string_view key = entry.substr(0, eq);
        bool overridden = false;
        for (const auto& kv : d.spawn_policy.env) {
            if (kv.first == key) {
                overridden = true;
                break;
            }
        }
        if (!overridden) env_storage.emplace_back(entry);
    }
    for (const auto& kv : d.spawn_policy.env) env_storage.push_back(kv.first + "=" + kv.second);
    std::vector<char*> envp;
    envp.reserve(env_storage.size() + 1);
    for (auto& s : env_storage) envp.push_back(const_cast<char*>(s.c_str()));
    envp.push_back(nullptr);

    const LspSpawnPolicy policy = d.spawn_policy; /* copied: spawner reads only */

    /* posix_spawnp searched PATH in the child; execve cannot, so resolve it
     * here.  The search uses the caller's PATH, like posix_spawnp. */
    std::string exec_path = program;
    if (exec_path.find('/') == std::string::npos) {
        const char* path_env = std::getenv("PATH");
        const std::string path_list =
            path_env != nullptr ? path_env : "/usr/local/bin:/usr/bin:/bin";
        size_t begin = 0;
        for (;;) {
            const size_t end = path_list.find(':', begin);
            const std::string dir =
                path_list.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
            const std::string candidate = (dir.empty() ? std::string(".") : dir) + "/" + program;
            if (::access(candidate.c_str(), X_OK) == 0) {
                exec_path = candidate;
                break;
            }
            if (end == std::string::npos) break;
            begin = end + 1;
        }
    }

    /* A raw fork from a multithreaded daemon is unsafe, so the child is made
     * with vfork (the same primitive posix_spawn uses): the calling thread is
     * suspended until exec, the child only makes async-signal-safe syscalls,
     * and it never touches the parent's memory.
     *
     * rlimits are process-wide, so they are applied in the CHILD after vfork
     * and before exec, never in this process.  Lowering the hard limit in the
     * parent would be irreversible (raising it back needs CAP_SYS_RESOURCE),
     * which is exactly how a spawn used to leak RLIMIT_CPU into its caller.
     * Landlock and the seccomp net/namespace filter are per-thread and inherited across
     * exec, so they are applied on a short-lived spawner thread.  A cgroup
     * move is process-wide, so it is done by child pid afterwards. */
    pid_t pid = -1;
    int   spawn_err = 0;
    {
        std::thread spawner([&] {
            if (policy.sandbox) {
                cyber::sandbox::LandlockPolicy ll;
                ll.read_only_paths  = policy.read_only_paths;
                ll.read_write_paths = policy.read_write_paths;
                ll.block_network    = policy.block_network;
                ll.enforce_abi6_scope = true;
                ll.allow_ro_fallback_on_enosys = false;
                const int rc = cyber::sandbox::apply_landlock_self(ll, nullptr);
                if (rc != 0) {
                    spawn_err = -rc;
                    return;
                }
            }
            if (policy.deny_inet_sockets) {
                const int rc = install_lsp_net_filter();
                if (rc != 0) {
                    spawn_err = -rc;
                    return;
                }
            }

            const pid_t child = ::vfork();
            if (child == 0) {
                /* Child: only dup2/close/setrlimit/execve/_exit.  A failure is
                 * reported through the O_CLOEXEC report pipe, never silently. */
                auto child_fail = [&](int err) {
                    (void)!::write(rep_pipe[1], &err, sizeof err);
                    ::_exit(125);
                };
                if (::dup2(in_pipe[0], STDIN_FILENO) < 0) child_fail(errno);
                if (::dup2(out_pipe[1], STDOUT_FILENO) < 0) child_fail(errno);
                if (in_pipe[0] > STDERR_FILENO) ::close(in_pipe[0]);
                if (in_pipe[1] > STDERR_FILENO) ::close(in_pipe[1]);
                if (out_pipe[0] > STDERR_FILENO) ::close(out_pipe[0]);
                if (out_pipe[1] > STDERR_FILENO) ::close(out_pipe[1]);
                if (rep_pipe[0] > STDERR_FILENO) ::close(rep_pipe[0]);
                if (policy.address_space_bytes != 0) {
                    rlimit lim {};
                    lim.rlim_cur = static_cast<rlim_t>(policy.address_space_bytes);
                    lim.rlim_max = static_cast<rlim_t>(policy.address_space_bytes);
                    if (::setrlimit(RLIMIT_AS, &lim) != 0) child_fail(errno);
                }
                if (policy.cpu_seconds != 0) {
                    rlimit lim {};
                    lim.rlim_cur = static_cast<rlim_t>(policy.cpu_seconds);
                    lim.rlim_max = static_cast<rlim_t>(policy.cpu_seconds + 1);
                    if (::setrlimit(RLIMIT_CPU, &lim) != 0) child_fail(errno);
                }
                ::execve(exec_path.c_str(), argv.data(), envp.data());
                child_fail(errno);
            }
            if (child < 0) {
                spawn_err = errno;
                return;
            }
            /* vfork returns only once the child has exec'd or _exit'd.  A
             * zombie means exec failed (its errno sits in the report pipe); a
             * live child is the spawned server and must not be reaped here. */
            int         status = 0;
            const pid_t r      = ::waitpid(child, &status, WNOHANG);
            pid = (r == child) ? -1 : child;
        });
        spawner.join();
    }

    if (pid > 0 && !policy.cgroup_procs.empty()) {
        const int cg_fd = ::open(policy.cgroup_procs.c_str(), O_WRONLY | O_CLOEXEC);
        const std::string pid_text = std::to_string(pid);
        int cg_err = 0;
        if (cg_fd < 0) {
            cg_err = errno;
        } else {
            const ssize_t n = ::write(cg_fd, pid_text.data(), pid_text.size());
            if (n != static_cast<ssize_t>(pid_text.size())) cg_err = errno;
            ::close(cg_fd);
        }
        if (cg_err != 0) {
            ::kill(pid, SIGKILL);
            while (::waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
            spawn_err = cg_err;
            pid = -1;
        }
    }

    if (spawn_err != 0) {
        const int err = spawn_err;
        (void)!::write(rep_pipe[1], &err, sizeof err);
    }
    ::close(rep_pipe[1]);

    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    if (::fcntl(rep_pipe[0], F_SETFL, O_NONBLOCK) != 0) { /* best effort */ }
    d.report_fd     = rep_pipe[0];
    d.write_fd      = in_pipe[1];
    d.read_fd       = out_pipe[0];
    d.child_pid     = pid;
    return true;
}

bool LspClient::connect_stream(int fd) {
    if (!impl_) return false;
    shutdown();
    if (fd < 0) {
        return impl_->fail(LspError::Etransport, "invalid stream fd");
    }
    impl_->read_fd  = fd;
    impl_->write_fd = fd;
    return true;
}

bool LspClient::initialize(const std::string& root_uri, std::string* err) {
    if (!impl_) return false;
    Impl& d = *impl_;
    if (!d.connected()) {
        d.fail(LspError::Etransport, "not connected");
        if (err) *err = error_string(d.last_error, d.last_error_message);
        return false;
    }

    const std::string params =
        "{\"processId\":null,"
        "\"clientInfo\":{\"name\":\"cyber-harness\",\"version\":\"1.0\"},"
        "\"rootUri\":" + json_quote(root_uri) +
        ",\"workspaceFolders\":null,"
        "\"capabilities\":{\"textDocument\":{"
        "\"synchronization\":{\"didOpen\":true},"
        "\"documentSymbol\":{\"hierarchicalDocumentSymbolSupport\":true},"
        "\"definition\":{\"linkSupport\":true},"
        "\"references\":{},"
        "\"hover\":{\"contentFormat\":[\"markdown\",\"plaintext\"]}}}}";

    LspError    e = LspError::None;
    std::string detail;
    Json        result;
    if (!d.request("initialize", params, result, e, detail)) {
        d.fail(e, detail);
        if (err) *err = error_string(e, detail);
        return false;
    }
    if (!d.send_notification("initialized", "{}", e, detail)) {
        d.fail(e, detail);
        if (err) *err = error_string(e, detail);
        return false;
    }
    d.initialized       = true;
    d.last_error        = LspError::None;
    d.last_error_message.clear();
    if (err) err->clear();
    return true;
}

bool LspClient::did_open(const std::string& uri, const std::string& language_id,
                         const std::string& text) {
    if (!impl_) return false;
    Impl& d = *impl_;
    if (!d.connected()) {
        return d.fail(LspError::Etransport, "not connected");
    }
    if (!d.initialized) {
        return d.fail(LspError::Eprotocol, "did_open before initialize");
    }
    const std::string params =
        "{\"textDocument\":{\"uri\":" + json_quote(uri) +
        ",\"languageId\":" + json_quote(language_id) +
        ",\"version\":1,\"text\":" + json_quote(text) + "}}";
    LspError    e = LspError::None;
    std::string detail;
    if (!d.send_notification("textDocument/didOpen", params, e, detail)) {
        return d.fail(e, detail);
    }
    d.last_error = LspError::None;
    d.last_error_message.clear();
    return true;
}

std::vector<LspLocation> LspClient::position_request(const char* method,
                                                     const std::string& uri,
                                                     uint32_t line,
                                                     uint32_t character,
                                                     bool references) {
    std::vector<LspLocation> out;
    if (!impl_) return out;
    Impl& d = *impl_;
    if (!d.connected()) {
        d.fail(LspError::Etransport, "not connected");
        return out;
    }
    if (!d.initialized) {
        d.fail(LspError::Eprotocol, std::string(method) + " before initialize");
        return out;
    }
    std::string params =
        "{\"textDocument\":{\"uri\":" + json_quote(uri) +
        "},\"position\":{\"line\":" + std::to_string(line) +
        ",\"character\":" + std::to_string(character) + "}";
    if (references) {
        params += ",\"context\":{\"includeDeclaration\":true}";
    }
    params += "}";

    LspError    e = LspError::None;
    std::string detail;
    Json        result;
    if (!d.request(method, params, result, e, detail)) {
        d.fail(e, detail);
        return out;
    }
    if (!add_location(result, out, e, detail)) {
        d.fail(e, detail);
        return {};
    }
    d.last_error = LspError::None;
    d.last_error_message.clear();
    return out;
}

std::vector<LspLocation> LspClient::definition(const std::string& uri, uint32_t line,
                                              uint32_t character) {
    return position_request("textDocument/definition", uri, line, character, false);
}

std::vector<LspLocation> LspClient::references(const std::string& uri, uint32_t line,
                                               uint32_t character) {
    return position_request("textDocument/references", uri, line, character, true);
}

std::vector<LspDocumentSymbol> LspClient::document_symbols(const std::string& uri) {
    std::vector<LspDocumentSymbol> out;
    if (!impl_) return out;
    Impl& d = *impl_;
    if (!d.connected()) {
        d.fail(LspError::Etransport, "not connected");
        return out;
    }
    if (!d.initialized) {
        d.fail(LspError::Eprotocol, "document_symbols before initialize");
        return out;
    }
    const std::string params = "{\"textDocument\":{\"uri\":" + json_quote(uri) + "}}";
    LspError          e = LspError::None;
    std::string       detail;
    Json              result;
    if (!d.request("textDocument/documentSymbol", params, result, e, detail)) {
        d.fail(e, detail);
        return out;
    }
    if (!result.is_null() && !add_document_symbols(result, out)) {
        d.fail(LspError::Eprotocol, "malformed documentSymbol result");
        return {};
    }
    d.last_error = LspError::None;
    d.last_error_message.clear();
    return out;
}

bool LspClient::hover(const std::string& uri, uint32_t line, uint32_t character,
                      LspHover* out) {
    if (!impl_) return false;
    Impl& d = *impl_;
    if (!d.connected()) {
        d.fail(LspError::Etransport, "not connected");
        return false;
    }
    if (!d.initialized) {
        d.fail(LspError::Eprotocol, "hover before initialize");
        return false;
    }
    const std::string params =
        "{\"textDocument\":{\"uri\":" + json_quote(uri) +
        "},\"position\":{\"line\":" + std::to_string(line) +
        ",\"character\":" + std::to_string(character) + "}}";
    LspError    e = LspError::None;
    std::string detail;
    Json        result;
    if (!d.request("textDocument/hover", params, result, e, detail)) {
        d.fail(e, detail);
        return false;
    }
    if (result.is_null()) {
        if (out) *out = LspHover{};
        d.last_error = LspError::None;
        d.last_error_message.clear();
        return false;
    }
    LspHover parsed;
    if (!parse_hover(result, parsed)) {
        d.fail(LspError::Eprotocol, "malformed hover result");
        return false;
    }
    if (out) *out = std::move(parsed);
    d.last_error = LspError::None;
    d.last_error_message.clear();
    return true;
}

bool LspClient::shutdown() {
    if (!impl_) return true;
    Impl& d = *impl_;
    bool  clean = true;

    if (d.connected() && d.initialized) {
        /* Bound the polite handshake: a wedged server must not hold shutdown
         * for the full request timeout. */
        const uint32_t saved = d.timeout_ms;
        d.timeout_ms = std::min<uint32_t>(saved, 2000);
        LspError    e = LspError::None;
        std::string detail;
        Json        result;
        if (!d.request("shutdown", "{}", result, e, detail)) {
            clean = false;
        } else {
            d.send_notification("exit", "{}", e, detail);
        }
        d.timeout_ms = saved;
    }

    if (d.child_pid > 0) {
        if (d.write_fd >= 0) {
            ::close(d.write_fd);
            d.write_fd = -1;
        }
        bool reaped = false;
        for (int i = 0; i < 200 && !reaped; ++i) {
            int         status = 0;
            const pid_t r      = ::waitpid(d.child_pid, &status, WNOHANG);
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
                int         status = 0;
                const pid_t r      = ::waitpid(d.child_pid, &status, WNOHANG);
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
        if (d.report_fd >= 0) {
            ::close(d.report_fd);
            d.report_fd = -1;
        }
    } else {
        const int r = d.read_fd;
        const int w = d.write_fd;
        d.read_fd   = -1;
        d.write_fd  = -1;
        if (w >= 0) ::close(w);
        if (r >= 0 && r != w) ::close(r);
        if (d.report_fd >= 0) {
            ::close(d.report_fd);
            d.report_fd = -1;
        }
    }

    d.rx_buf.clear();
    d.pending.clear();
    d.initialized       = false;
    d.last_error        = LspError::None;
    d.last_error_message.clear();
    return clean;
}

bool LspClient::connected() const noexcept {
    return impl_ && impl_->connected();
}

LspError LspClient::last_error() const noexcept {
    return impl_ ? impl_->last_error : LspError::None;
}

const std::string& LspClient::last_error_message() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->last_error_message : empty;
}

/* =========================================================================
 * Session pool
 * ========================================================================= */

LspPool::LspPool(size_t capacity)
    : connector_(), entries_(), capacity_(capacity == 0 ? 1 : capacity) {
    connector_ = [](const ServerSpec& spec, std::string* err)
        -> std::unique_ptr<LspClient> {
        auto client = std::make_unique<LspClient>();
        client->set_spawn_policy(spec.spawn);
        if (!client->connect_stdio(spec.program, spec.args)) {
            if (err) *err = error_string(client->last_error(),
                                         client->last_error_message());
            return nullptr;
        }
        if (!client->initialize(spec.root_uri, err)) {
            const int spawn_err = client->take_spawn_errno();
            if (err != nullptr && spawn_err != 0) {
                *err = std::string("sandbox-denied:") +
                       std::strerror(spawn_err) + " (" + std::to_string(spawn_err) + ")";
            }
            client->shutdown();
            return nullptr;
        }
        return client;
    };
}

LspPool::~LspPool() { clear(); }

void LspPool::set_connector(Connector connector) {
    connector_ = std::move(connector);
}

LspClient* LspPool::acquire(const std::string& key, const ServerSpec& spec,
                           std::string* err) {
    ++tick_;

    for (const auto& entry : entries_) {
        if (entry->key == key) {
            if (entry->client && entry->client->connected()) {
                ++entry->leases;
                entry->last_used = tick_;
                return entry->client.get();
            }
            if (entry->leases != 0) {
                if (err) *err = "session for key is disconnected but leased: " + key;
                return nullptr;
            }
        }
    }

    /* Drop stale unleased entries for this key before creating a fresh one. */
    for (auto it = entries_.begin(); it != entries_.end();) {
        if ((*it)->key == key && (*it)->leases == 0) {
            (*it)->client->shutdown();
            it = entries_.erase(it);
        } else {
            ++it;
        }
    }

    if (entries_.size() >= capacity_) {
        auto victim = entries_.end();
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if ((*it)->leases == 0 &&
                (victim == entries_.end() || (*it)->last_used < (*victim)->last_used)) {
                victim = it;
            }
        }
        if (victim == entries_.end()) {
            if (err) *err = "pool at hard cap and every session is leased";
            return nullptr;
        }
        (*victim)->client->shutdown();
        entries_.erase(victim);
    }

    std::string              local_err;
    std::unique_ptr<LspClient> client = connector_(spec, &local_err);
    if (!client) {
        if (err) *err = local_err.empty() ? "connector failed" : local_err;
        return nullptr;
    }
    auto entry     = std::make_unique<Entry>();
    entry->key     = key;
    entry->client  = std::move(client);
    entry->leases  = 1;
    entry->last_used = tick_;
    LspClient* raw = entry->client.get();
    entries_.push_back(std::move(entry));
    return raw;
}

void LspPool::release(const std::string& key) {
    for (const auto& entry : entries_) {
        if (entry->key == key) {
            if (entry->leases > 0) --entry->leases;
            return;
        }
    }
}

bool LspPool::evict(const std::string& key) {
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if ((*it)->key == key) {
            if ((*it)->leases != 0) return false;
            (*it)->client->shutdown();
            entries_.erase(it);
            return true;
        }
    }
    return false;
}

void LspPool::clear() {
    for (const auto& entry : entries_) {
        if (entry->client) entry->client->shutdown();
    }
    entries_.clear();
}

size_t LspPool::size() const noexcept { return entries_.size(); }

size_t LspPool::capacity() const noexcept { return capacity_; }

size_t LspPool::leased() const noexcept {
    size_t n = 0;
    for (const auto& entry : entries_) n += entry->leases;
    return n;
}

bool LspPool::contains(const std::string& key) const noexcept {
    for (const auto& entry : entries_) {
        if (entry->key == key) return true;
    }
    return false;
}

} // namespace cyber::kg
