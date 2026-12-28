#pragma once

/*
 * Plan 19 §17 / Plan 20 §2.8: bounded LSP client and session pool.
 *
 * The client speaks LSP (JSON-RPC 2.0) over a child process' stdin/stdout
 * (fork + execvp with an argv vector; never a shell) or over an already
 * connected stream fd (used by tests).  Messages use the base-protocol
 * Content-Length framing:
 *
 *     Content-Length: <N>\r\n
 *     \r\n
 *     <N bytes of JSON>
 *
 * A single inbound or outbound message is bounded (16 MiB by default); a
 * larger declared length is rejected as Eprotocol instead of buffered.
 *
 * The pool owns at most N clients keyed by language/root.  Acquiring an
 * existing key leases the same client; a new key at the hard cap evicts the
 * least-recently-used unleased client, and fails rather than exceed the cap
 * when every client is leased.
 *
 * Supported semantic requests: initialize, didOpen, documentSymbol,
 * definition, references, hover, shutdown/exit.  The unit seam is an
 * in-process mock over socketpair(); one integration test additionally starts
 * a real clangd when installed.
 *
 * NODATA (honestly not implemented in this slice):
 *   - No semantic-token, diagnostics, workspace/symbol, rename or code-action
 *     requests.
 *   - No cancellation ($/cancelRequest) and no server-initiated request
 *     handlers beyond replying null to keep the stream in sync.
 */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace cyber::kg {

enum class LspError : uint8_t {
    None = 0,
    Etransport,
    Etimeout,
    Eprotocol,
    Eserver
};

const char* lsp_error_name(LspError err) noexcept;

struct LspLocation {
    std::string uri;
    uint32_t    line      = 0;
    uint32_t    character = 0;
};

/* Child-process hardening for a spawned language server (Plan 19 §6,
 * CW_A19_LSP_UNSANDBOXED).  Everything is applied in the forked child after
 * the pipes are wired and before exec, so it never mutates the parent.
 *
 *  - sandbox: Landlock ruleset (read-only tree + writable scratch) via the
 *    shared `cyber::sandbox` policy.  A setup failure is reported to the
 *    parent as an errno (never silently ignored).
 *  - block_network: Landlock ABI>=4 TCP bind/connect denial.
 *  - deny_inet_sockets: a seccomp filter matching the sandbox subsystem's
 *    network contract: socket()/socketpair() succeed only for AF_UNIX
 *    (AF_INET, AF_INET6, AF_PACKET, AF_NETLINK and every other family return
 *    EPERM), bind()/connect() return EPERM, and clone() with a namespace flag
 *    returns EPERM (clone3 returns ENOSYS).  A foreign arch is killed.  On a
 *    host without seccomp the install fails with a typed errno (reported
 *    through take_spawn_errno); confinement is never claimed silently.
 *  - address_space_bytes / cpu_seconds: RLIMIT_AS / RLIMIT_CPU (0 = keep).
 *  - env: additions/overrides (for example TMPDIR=<scratch>) used for exec.
 *  - cgroup_procs: when non-empty the child joins that cgroup v2 by writing
 *    "0" to it (best effort; the parent owns creation/removal).
 */
struct LspSpawnPolicy {
    bool                     sandbox           = false;
    bool                     block_network     = true;
    bool                     deny_inet_sockets = false;
    uint64_t                 address_space_bytes = 0;
    uint64_t                 cpu_seconds         = 0;
    std::vector<std::string> read_only_paths;
    std::vector<std::string> read_write_paths;
    std::vector<std::pair<std::string, std::string>> env;
    std::string              cgroup_procs;
};

/* Child-side half of LspSpawnPolicy: applies rlimits, cgroup join, Landlock
 * and seccomp.  Only async-signal-safe calls once forked.  Returns 0 on
 * success or -errno; the caller must report and exit, never exec. */
int harden_child(const LspSpawnPolicy& policy) noexcept;

/* One entry of textDocument/documentSymbol, flattened from the server's
 * hierarchical DocumentSymbol[] (children included).  All positions are
 * 0-based LSP positions.  `range` bounds the whole declaration (body
 * included); `selection_start_*` is the identifier itself. */
struct LspDocumentSymbol {
    std::string name;
    uint32_t    kind                     = 0;
    uint32_t    start_line               = 0;
    uint32_t    start_character          = 0;
    uint32_t    end_line                 = 0;
    uint32_t    end_character            = 0;
    uint32_t    selection_start_line     = 0;
    uint32_t    selection_start_character = 0;
};

/* One textDocument/hover result.  `text` is the concatenated markup/plain
 * contents; `*_line/character` are the optional range start (0 when absent). */
struct LspHover {
    std::string text;
    uint32_t    start_line      = 0;
    uint32_t    start_character = 0;
    uint32_t    end_line        = 0;
    uint32_t    end_character   = 0;
    bool        has_range       = false;
};

class LspClient {
public:
    LspClient();
    ~LspClient();

    LspClient(const LspClient&)            = delete;
    LspClient& operator=(const LspClient&) = delete;
    LspClient(LspClient&&) noexcept;
    LspClient& operator=(LspClient&&) noexcept;

    /* Request timeout.  Default 30 000 ms. */
    void     set_timeout_ms(uint32_t ms) noexcept;
    uint32_t timeout_ms() const noexcept;

    /* Hard cap on one inbound or outbound message.  Default 16 MiB. */
    void   set_max_message_bytes(size_t bytes) noexcept;
    size_t max_message_bytes() const noexcept;

    /* Spawn `program` with argv `args` and speak LSP over its stdin/stdout.
     * `program` is argv[0]; never goes through a shell. */
    bool connect_stdio(const std::string& program, const std::vector<std::string>& args);

    /* Apply this policy to every child spawned by connect_stdio().  Set it
     * before connecting; a later connect reads the current value. */
    void            set_spawn_policy(const LspSpawnPolicy& policy);
    LspSpawnPolicy  spawn_policy() const;

    /* Errno reported by the child's hardening step (0 = none).  Drains the
     * report pipe, so a successful exec (pipe closed by O_CLOEXEC) always
     * yields 0.  Call after a failed handshake to type a denial. */
    int take_spawn_errno();

    /* Pid of the spawned server, or -1 when none (stream/embedded clients). */
    int child_pid() const noexcept;

    /* Test/embedding seam: adopt an already-connected full-duplex stream fd
     * (for example one end of a socketpair).  The client takes ownership and
     * closes it on shutdown(). */
    bool connect_stream(int fd);

    /* LSP initialize request followed by the initialized notification. */
    bool initialize(const std::string& root_uri, std::string* err = nullptr);

    bool did_open(const std::string& uri, const std::string& language_id,
                  const std::string& text);

    std::vector<LspLocation> definition(const std::string& uri, uint32_t line,
                                       uint32_t character);

    std::vector<LspLocation> references(const std::string& uri, uint32_t line,
                                       uint32_t character);

    /* textDocument/documentSymbol, flattened depth-first.  Empty on an
     * unconnected client, a protocol error or a server without the
     * capability; check last_error() to distinguish "no symbols" from a
     * failure. */
    std::vector<LspDocumentSymbol> document_symbols(const std::string& uri);

    /* textDocument/hover.  Returns true and fills `out` when the server
     * returned a hover payload; returns false with last_error()==None when the
     * server answered null (no hover).  A protocol/transport/server error sets
     * last_error() and returns false. */
    bool hover(const std::string& uri, uint32_t line, uint32_t character,
               LspHover* out = nullptr);

    /* Send shutdown/exit when initialized, then close fds and reap the child
     * (terminating it if needed).  Returns false if the polite handshake did
     * not complete; the process and descriptors are released either way. */
    bool shutdown();

    bool connected() const noexcept;

    LspError           last_error() const noexcept;
    const std::string& last_error_message() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;

    std::vector<LspLocation> position_request(const char* method,
                                              const std::string& uri,
                                              uint32_t line, uint32_t character,
                                              bool references);
};

class LspPool {
public:
    struct ServerSpec {
        std::string              program;
        std::vector<std::string> args;
        std::string              root_uri;
        LspSpawnPolicy           spawn; /* applied before connect_stdio */
    };

    /* Creates and initializes a client.  The default connector spawns
     * `program` and performs the initialize handshake. */
    using Connector = std::function<std::unique_ptr<LspClient>(const ServerSpec&,
                                                               std::string*)>;

    explicit LspPool(size_t capacity = 4);
    ~LspPool();

    LspPool(const LspPool&)            = delete;
    LspPool& operator=(const LspPool&) = delete;

    void set_connector(Connector connector);

    /* Lease the client for `key`, creating it through the connector when
     * absent.  Returns nullptr (with `err` set) at the hard cap when every
     * client is leased, or when the connector fails. */
    LspClient* acquire(const std::string& key, const ServerSpec& spec,
                       std::string* err = nullptr);

    void release(const std::string& key);

    /* Shut down and drop `key`.  Refuses (false) while it is leased. */
    bool evict(const std::string& key);

    void clear();

    size_t size() const noexcept;
    size_t capacity() const noexcept;
    size_t leased() const noexcept;
    bool   contains(const std::string& key) const noexcept;

private:
    struct Entry {
        std::string               key;
        std::unique_ptr<LspClient> client;
        uint32_t                  leases    = 0;
        uint64_t                  last_used = 0;
    };

    Connector                               connector_;
    std::vector<std::unique_ptr<Entry>>      entries_;
    size_t                                  capacity_;
    uint64_t                                tick_ = 0;
};

} // namespace cyber::kg
