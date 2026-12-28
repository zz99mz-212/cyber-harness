#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace cyber::mcp_client {

/* ============================================================================
 * MCP client (Plan 23, client half)
 *
 * Lets cyber-harness connect OUT to another harness / MCP server instead of
 * only serving.  Three transports are implemented in this slice:
 *
 *   Stdio : JSON-RPC 2.0, newline-delimited, over a child process' stdin/stdout
 *           (posix_spawnp with an argv vector; never a shell) or over any
 *           already-connected stream fd (connect_stream, used by tests).
 *   Uds   : newline-delimited JSON-RPC over an AF_UNIX stream socket.  The
 *           socket path must be a socket and must not be group/world writable.
 *   Http  : plain HTTP/1.1 POST over a TCP socket, host-allowlisted.  Request
 *           bodies use Content-Length; responses accept Content-Length,
 *           chunked transfer-encoding, or newline-delimited bodies, plus a
 *           minimal text/event-stream "data:" extraction.  Optional bearer
 *           auth (Authorization: Bearer ...) and Mcp-Session-Id capture.
 *
 * Every reply is framed before a caller sees it: malformed JSON, batch
 * arrays, trailing data and an id that does not match the request are typed
 * Eprotocol errors, never an empty success.  A reply larger than
 * max_response_bytes() (or a request larger than max_request_bytes()) is a
 * typed Ebudget error; a silent peer is Etimeout and the client stays reusable.
 *
 * TLS / auth policy (fail-closed, CW_A23_TLS_DOWNGRADE):
 *   - TLS itself is not implemented in this slice.  connect_https() and
 *     connect_http() on a TLS-required host/credential fail closed with typed
 *     Enodata ("NODATA:tls-credentials-missing" or "NODATA:tls-not-implemented")
 *     and never open a plaintext socket.
 *   - Marking a host TLS-required makes plain connect_http() refuse with
 *     Enodata "NODATA:tls-required-no-plaintext-downgrade:CW_A23_TLS_DOWNGRADE".
 *   - A bearer token is sent only over loopback plaintext; a non-loopback
 *     plaintext request with a token is refused, and a non-loopback plaintext
 *     request without a token is refused as NODATA:auth-not-configured.
 *
 * Authority / session binding (Plan 23 §2/§5, CW_A23_SECOND_AUTHORITY):
 *   - set_authority() declares the client's authority in initialize
 *     params._meta.authority; the server's reported authority must match or
 *     initialize fails Eauthority.
 *   - initialize captures _meta.session_id (and Mcp-Session-Id on HTTP).
 *     set_expected_session()/set_require_session_bound() reject a missing,
 *     wrong, or changing session with Eauthority; subsequent calls carry the
 *     bound session/authority in params._meta.
 *   - Cancellation: cancel_request()/request_cancel() propagate
 *     notifications/cancelled for the in-flight id and fail typed Ecancelled.
 *
 * Still NODATA (honestly not implemented in this slice):
 *   - TLS handshake / certificate verification (policy is fail-closed only).
 *   - HTTP/2, HTTP/3, WebSocket.
 *   - Server->client GET stream, SSE resumability.
 *   - DNS/IP pinning and SSRF filtering beyond the explicit host allowlist.
 * ========================================================================== */

struct McpTool {
    std::string name;
    std::string description;
    std::string input_schema_json;
};

struct McpResult {
    bool        ok = false;
    std::string content_json;   /* raw JSON of the JSON-RPC "result" value */
    std::string error_code;     /* typed name ("Etimeout", ...) or peer code ("-32601") */
    std::string error_message;
};

/* Typed local failures.  Peer JSON-RPC errors are reported with their numeric
 * code string in McpResult::error_code instead. */
enum class McpError : uint8_t {
    None = 0,
    Etransport,
    Etimeout,
    Eprotocol,
    Etool,
    Eegress,
    Ebudget,
    Enodata,
    Eauth,
    Eauthority,
    Ecancelled
};

const char* mcp_error_name(McpError err) noexcept;

enum class McpAuthorityRole : uint8_t { None = 0, Authority, Subordinate };
const char* mcp_authority_role_name(McpAuthorityRole role) noexcept;

/* TLS policy material.  All three paths must be populated for a policy to
 * count as configured; an incomplete policy is NODATA:tls-credentials-missing.
 * Even a complete policy fails closed as NODATA:tls-not-implemented until a
 * verified TLS stack is wired. */
struct McpTlsPolicy {
    std::string ca_file;
    std::string client_cert_file;
    std::string client_key_file;

    bool configured() const noexcept {
        return !ca_file.empty() && !client_cert_file.empty() && !client_key_file.empty();
    }
};

class McpClient {
public:
    enum class Transport { Stdio, Http, Uds };

    McpClient();
    ~McpClient();

    McpClient(const McpClient&)            = delete;
    McpClient& operator=(const McpClient&) = delete;
    McpClient(McpClient&&) noexcept;
    McpClient& operator=(McpClient&&) noexcept;

    /* Request timeout for connect/write/read.  Default 30 000 ms. */
    void     set_timeout_ms(uint32_t ms) noexcept;
    uint32_t timeout_ms() const noexcept;

    /* Hard cap on a single response.  Default 16 MiB. */
    void   set_max_response_bytes(size_t bytes) noexcept;
    size_t max_response_bytes() const noexcept;

    /* Hard cap on a single outbound request.  Default 4 MiB. */
    void   set_max_request_bytes(size_t bytes) noexcept;
    size_t max_request_bytes() const noexcept;

    /* Egress allowlist for HTTP.  Empty by default: every host is denied
     * until explicitly allowed.  Matching is case-insensitive. */
    void allow_host(const std::string& host);
    bool host_allowed(const std::string& host) const;

    /* TLS policy.  Fail-closed: no plaintext fallback, typed Enodata NODATA. */
    void          set_tls_policy(const McpTlsPolicy& policy);
    McpTlsPolicy  tls_policy() const;
    bool          tls_configured() const noexcept;
    void          require_tls_for_host(const std::string& host);
    bool          host_requires_tls(const std::string& host) const;

    /* Bearer credential for HTTP.  Returns false (and changes nothing) for an
     * empty token or one containing whitespace/control characters. */
    bool set_auth_token(const std::string& token);
    void clear_auth_token();
    bool auth_configured() const noexcept;

    /* Client identity sent in initialize clientInfo.name (and therefore the
     * server-side per-client isolation key). */
    void               set_client_name(const std::string& name);
    const std::string& client_name() const noexcept;

    /* Authority declaration / expectations.  A declared authority must be
     * echoed by the server ("role":"authority","id":<same>) at initialize or
     * the client fails Eauthority (second-authority rejection). */
    void set_authority(const std::string& authority_id,
                       McpAuthorityRole role = McpAuthorityRole::Authority);
    void set_expected_authority(const std::string& authority_id);
    const std::string& authority_id() const noexcept;
    McpAuthorityRole   authority_role() const noexcept;
    const std::string& expected_authority() const noexcept;
    const std::string& server_authority_id() const noexcept;
    const std::string& server_authority_role() const noexcept;

    /* Session binding.  initialize captures _meta.session_id (and the HTTP
     * Mcp-Session-Id header).  set_expected_session() requires that exact id;
     * set_require_session_bound(true) rejects calls before any session exists. */
    void set_expected_session(const std::string& session_id);
    void set_require_session_bound(bool require) noexcept;
    bool require_session_bound() const noexcept;
    const std::string& session_id() const noexcept;

    /* Spawn `program` with argv `args` (argv[0] is the program) and speak
     * newline-delimited JSON-RPC over its stdin/stdout.  Never uses a shell. */
    bool connect_stdio(const std::string& program, const std::vector<std::string>& args);

    /* Plain HTTP/1.1 (no TLS).  The host must be on the egress allowlist. */
    bool connect_http(const std::string& host, uint16_t port);

    /* TLS HTTP.  Always fails closed with typed Enodata NODATA:... in this
     * slice; never falls back to plaintext. */
    bool connect_https(const std::string& host, uint16_t port);

    /* Unix-domain socket transport.  The path must exist, be a socket, and not
     * be group/world writable. */
    bool connect_uds(const std::string& path, std::string* err = nullptr);

    /* Test/embedding seam: adopt an already-connected stream fd (for example
     * one end of a socketpair) with newline-delimited framing.  The client
     * takes ownership and closes it on shutdown(). */
    bool connect_stream(int fd);

    /* JSON-RPC initialize + notifications/initialized handshake.  `err`, when
     * non-null, receives a typed "E<name>: detail" string on failure. */
    bool initialize(std::string* err = nullptr,
                    const std::string& requested_version = "2025-11-25");

    std::vector<McpTool> list_tools(std::string* err = nullptr);

    /* `args_json` must be a JSON object (or empty for {}). */
    McpResult call_tool(const std::string& name, const std::string& args_json);

    /* Send a JSON-RPC notification (no response expected). */
    bool notify(const std::string& method, const std::string& params_json = {},
                std::string* err = nullptr);

    /* Cancellation.  cancel_request(id) sends notifications/cancelled for `id`
     * (or flags the in-flight request when `id` matches); request_cancel() is
     * safe from another thread while a call is blocked. */
    bool     cancel_request(uint64_t request_id,
                            const std::string& reason = "client-cancelled");
    void     request_cancel();
    uint64_t last_request_id() const noexcept;

    /* Close fds, reap the child (terminating it if needed), and reset session
     * state.  Configuration (timeouts, limits, allowlist, TLS/auth policy,
     * client name, authority expectations) is retained. */
    void shutdown();

    Transport transport() const noexcept;
    bool      connected() const noexcept;

    const std::string& protocol_version() const noexcept;
    const std::string& server_name() const noexcept;

    McpError           last_error() const noexcept;
    const std::string& last_error_message() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace cyber::mcp_client
