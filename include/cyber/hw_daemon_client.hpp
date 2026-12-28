#pragma once

/* ============================================================================
 * SO_PEERCRED-verified client seam to the optional privileged hardware-QoS
 * helper daemon (Plan 31 section 10.1 / Wave 13 L13.6, REQ-31-58; the HighNoon
 * pattern).
 *
 * cyberd stays strictly unprivileged. This client NEVER writes
 * /dev/cpu/<n>/msr, never writes sysfs, and never calls sched_setaffinity /
 * sched_setattr itself: it only sends a typed *proposal* over a UNIX stream
 * socket to an operator-signed privileged helper, which decides whether and
 * when to act. The client cannot observe or force an application.
 *
 * Trust model (fail closed):
 *   - adopt_fd()/connect() call getsockopt(SO_PEERCRED) on the connected
 *     socket and check the peer's uid/pid against HwDaemonPeerPolicy BEFORE a
 *     single byte is sent. The default policy accepts uid 0 (the root helper)
 *     and any pid.
 *   - verified credentials that do not match: RED:peer-cred-mismatch; the
 *     socket is closed and the request is never sent.
 *   - absent / refused socket, send/recv failure or reply timeout:
 *     NODATA:daemon-unavailable (sys_errno carries ENOENT/ECONNREFUSED/
 *     ETIMEDOUT/EPIPE/... so the caller can still tell them apart). connect()
 *     is bounded (kHwDaemonConnectTimeoutMs): a full listener backlog surfaces
 *     as ETIMEDOUT instead of blocking the caller.
 *   - getsockopt(SO_PEERCRED) fails (peer is not a connected AF_UNIX socket):
 *     NODATA:peer-cred-unavailable - unverifiable is never treated as trusted.
 *   - malformed / checksum-failing / request-id-mismatched reply:
 *     RED:protocol-error.
 *   - more than the fixed kHwQosReplyWireBytes reply frame arrives:
 *     RED:reply-too-large (sys_errno EMSGSIZE) - the stream is closed, the
 *     excess is never silently ignored.
 *
 * Wire protocol: fixed 48-byte request and 32-byte reply frames, little-
 * endian fields, FNV-1a checksum. Every request carries the proposal-only and
 * read-only flags; they are protocol invariants forced by the encoder, never
 * caller-supplied. HwDaemonReply::applied is always false by construction.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace cyber::hw {

/* Static typed-absence / RED reasons. string_view over literals keeps the
 * proposal path allocation-free and the values comparable by content. */
inline constexpr std::string_view kHwDaemonNoDataUnavailable =
    "NODATA:daemon-unavailable";
inline constexpr std::string_view kHwDaemonNoDataPeerCredUnavailable =
    "NODATA:peer-cred-unavailable";
inline constexpr std::string_view kHwDaemonRedPeerCredMismatch =
    "RED:peer-cred-mismatch";
inline constexpr std::string_view kHwDaemonRedProtocolError = "RED:protocol-error";
inline constexpr std::string_view kHwDaemonRedInvalidRequest = "RED:invalid-request";
inline constexpr std::string_view kHwDaemonRedReplyTooLarge = "RED:reply-too-large";
inline constexpr std::string_view kHwDaemonNoDataNonLinux    = "NODATA:non-linux";

/* Upper bound on the AF_UNIX connect() attempt. A listener whose backlog is
 * full makes connect() return EAGAIN forever; the client retries in short
 * slices until this deadline and then reports NODATA:daemon-unavailable
 * (ETIMEDOUT) instead of blocking. */
inline constexpr int kHwDaemonConnectTimeoutMs = 250;

/* ------------------------------------------------------------- request ---- */

/* The three QoS knobs HighNoon's helper exposes. Each request names exactly
 * one kind; the meaningful payload fields are documented per kind. */
enum class HwQosKind : std::uint32_t {
    Affinity = 1, /* cpu_mask: bit n = logical CPU n (CPUSET up to 32 CPUs) */
    Uclamp   = 2, /* uclamp_min/max: sched_util_clamp values in [0, 1024]     */
    DvfsHint = 3, /* dvfs_hint_khz: performance hint in kHz, <= 8 000 000    */
};

const char* hw_qos_kind_name(HwQosKind kind) noexcept;

inline constexpr std::uint32_t kHwQosFlagProposalOnly = 1u << 0;
inline constexpr std::uint32_t kHwQosFlagReadOnly     = 1u << 1;
inline constexpr std::uint32_t kHwQosUclampCeiling    = 1024u;
inline constexpr std::uint32_t kHwQosDvfsCeilingKhz   = 8'000'000u;

struct HwQosRequest {
    HwQosKind     kind       = HwQosKind::Affinity;
    std::uint32_t flags      = 0; /* encoder ORs in ProposalOnly|ReadOnly */
    std::uint64_t request_id = 0; /* echoed by the daemon; 0 is allowed    */
    std::uint32_t cpu_mask   = 0;
    std::uint32_t uclamp_min = 0;
    std::uint32_t uclamp_max = 0;
    std::uint32_t dvfs_hint_khz = 0;
};

/* True when the request is well formed for its kind. Pure range checks; it
 * never touches the daemon. */
bool validate_hw_qos_request(const HwQosRequest& request) noexcept;

/* --------------------------------------------------------------- reply ---- */

enum class HwQosDisposition : std::uint32_t {
    ProposalQueued   = 0, /* the helper accepted the proposal for review */
    ProposalRejected = 1,
    Unsupported      = 2, /* this helper build does not expose the knob   */
};

const char* hw_qos_disposition_name(HwQosDisposition disposition) noexcept;

enum class HwDaemonStatus : std::uint8_t {
    Ok = 0,
    NoDataDaemonUnavailable,
    NoDataPeerCredUnavailable,
    RedPeerCredMismatch,
    RedProtocolError,
    RedInvalidRequest,
    NoDataNonLinux,
    RedReplyTooLarge,
};

/* The static reason for a status (empty for Ok). */
std::string_view hw_daemon_status_reason(HwDaemonStatus status) noexcept;

struct HwDaemonReply {
    HwDaemonStatus    status   = HwDaemonStatus::NoDataDaemonUnavailable;
    std::string_view  reason   = kHwDaemonNoDataUnavailable;
    HwQosDisposition  disposition = HwQosDisposition::ProposalRejected;
    bool              proposal_accepted = false;
    /* ALWAYS false: only the privileged helper can apply a proposal, and it
     * reports back out of band. Kept as an explicit field so a caller can
     * never mistake a queued proposal for an applied one. */
    bool              applied  = false;
    std::uint64_t     request_id = 0;
    std::uint32_t     daemon_detail = 0; /* helper-defined reason code */
    int               sys_errno = 0;     /* errno behind the status, or 0 */
};

/* ------------------------------------------------------------- peer ------ */

/* SO_PEERCRED snapshot. Fields are fixed-width so the header stays portable;
 * on Linux they map to pid_t / uid_t / gid_t. */
struct HwDaemonPeer {
    std::uint32_t uid   = 0;
    std::uint32_t gid   = 0;
    std::int32_t  pid   = 0;
    bool          valid = false;
};

struct HwDaemonPeerPolicy {
    /* Default: the privileged helper runs as root. expected_pid 0 = any pid;
     * a caller that spawns its own helper can pin the exact pid too. */
    std::uint32_t expected_uid = 0;
    std::int32_t  expected_pid = 0;
};

/* Read SO_PEERCRED from a connected AF_UNIX socket and compare it with
 * `policy`. Writes the observed credentials to `peer` (when non-null) even on
 * mismatch; `reason` (when non-null) receives a static reason on failure. */
HwDaemonStatus verify_peer_credentials(int fd, const HwDaemonPeerPolicy& policy,
                                      HwDaemonPeer* peer,
                                      std::string_view* reason) noexcept;

/* Pure credential comparator shared by verify_peer_credentials() and tests.
 * `observed` is normally the kernel's SO_PEERCRED snapshot; exposing the
 * comparison separately lets the fail-closed policy be exercised on a host
 * where the test process cannot change its uid (no CAP_SETUID). This function
 * grants no trust on its own: HwDaemonClient only ever calls
 * verify_peer_credentials(), which reads the real kernel credentials first. */
HwDaemonStatus verify_peer_credential_snapshot(const HwDaemonPeer& observed,
                                              const HwDaemonPeerPolicy& policy,
                                              std::string_view* reason) noexcept;

/* ------------------------------------------------------------- wire ------ */

inline constexpr std::size_t   kHwQosRequestWireBytes = 48;
inline constexpr std::size_t   kHwQosReplyWireBytes   = 32;
inline constexpr std::uint32_t kHwQosWireVersion      = 1;
inline constexpr std::uint32_t kHwQosRequestMagic     = 0x31515748u; /* "HWQ1" */
inline constexpr std::uint32_t kHwQosReplyMagic       = 0x31525748u; /* "HWR1" */

/* FNV-1a 32 over `bytes[0..n)`. */
std::uint32_t hw_qos_checksum(const std::uint8_t* bytes, std::size_t n) noexcept;

/* Encode/decode the fixed frames. encode_* force the proposal-only and
 * read-only flags. decode_* verify magic, version and checksum and never
 * trust reserved fields. Both return false on any malformed input. */
bool encode_hw_qos_request(const HwQosRequest& request, std::uint8_t* out,
                           std::size_t out_bytes) noexcept;
bool decode_hw_qos_request(const std::uint8_t* in, std::size_t in_bytes,
                           HwQosRequest* out) noexcept;
bool encode_hw_qos_reply(const HwDaemonReply& reply, std::uint8_t* out,
                         std::size_t out_bytes) noexcept;
bool decode_hw_qos_reply(const std::uint8_t* in, std::size_t in_bytes,
                         HwDaemonReply* out) noexcept;

/* ------------------------------------------------------------- client ---- */

class HwDaemonClient {
public:
    HwDaemonClient() noexcept = default;

    /* Connect to `socket_path` immediately (see connect()). */
    explicit HwDaemonClient(std::string socket_path,
                            HwDaemonPeerPolicy policy = {});
    /* Adopt an already-connected stream fd (tests / embedding). Ownership of
     * `connected_fd` transfers even when verification fails: the fd is
     * closed on failure. */
    HwDaemonClient(int connected_fd, HwDaemonPeerPolicy policy);

    ~HwDaemonClient();

    HwDaemonClient(const HwDaemonClient&)            = delete;
    HwDaemonClient& operator=(const HwDaemonClient&) = delete;
    HwDaemonClient(HwDaemonClient&&) noexcept;
    HwDaemonClient& operator=(HwDaemonClient&&) noexcept;

    /* AF_UNIX SOCK_STREAM connect + SO_PEERCRED verification. False on any
     * failure; status()/status_reason() carry the typed outcome. */
    bool connect(const std::string& socket_path);
    bool connect(const std::string& socket_path, const HwDaemonPeerPolicy& policy);

    /* Take ownership of a connected fd and verify its peer. False on any
     * failure (the fd is closed in that case). */
    bool adopt_fd(int connected_fd);

    void set_peer_policy(const HwDaemonPeerPolicy& policy) noexcept;
    HwDaemonPeerPolicy peer_policy() const noexcept;

    bool                connected() const noexcept;
    HwDaemonStatus      status() const noexcept;
    std::string_view    status_reason() const noexcept;
    const HwDaemonPeer& peer() const noexcept;

    /* Send one proposal and wait for the daemon's typed reply. Never mutates
     * hardware. On any failure the returned reply carries a typed status,
     * applied == false, and the request id. A broken stream is closed. */
    HwDaemonReply propose(const HwQosRequest& request, int timeout_ms = 250) noexcept;

    void close() noexcept;

private:
    void close_with(HwDaemonStatus status, std::string_view reason,
                    int sys_errno) noexcept;

    int                 fd_ = -1;
    HwDaemonPeerPolicy  policy_{};
    HwDaemonPeer        peer_{};
    HwDaemonStatus      status_ = HwDaemonStatus::NoDataDaemonUnavailable;
    std::string_view    reason_ = kHwDaemonNoDataUnavailable;
    int                 sys_errno_ = 0;
};

} // namespace cyber::hw
