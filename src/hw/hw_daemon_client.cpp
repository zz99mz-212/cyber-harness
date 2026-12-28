// SO_PEERCRED-verified hardware-QoS helper client (Plan 31 section 10.1 /
// Wave 13 L13.6, REQ-31-58). See include/cyber/hw_daemon_client.hpp for the
// trust model, the wire protocol and the fail-closed reason vocabulary.
//
// This translation unit never opens /dev/cpu/<n>/msr, never writes sysfs and
// never changes this process' affinity / uclamp / DVFS: it only frames a
// proposal and sends it to the privileged helper over an AF_UNIX socket.

#include "cyber/hw_daemon_client.hpp"

#include <cerrno>
#include <chrono>
#include <cstring>

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

#if defined(__linux__)
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#endif

namespace cyber::hw {

namespace {

using Clock     = std::chrono::steady_clock;
using TimePoint = Clock::time_point;

void close_fd(int fd) noexcept {
    if (fd < 0) return;
#if defined(_WIN32)
    ::_close(fd);
#else
    ::close(fd);
#endif
}

void put_u32(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v);
    p[1] = static_cast<std::uint8_t>(v >> 8);
    p[2] = static_cast<std::uint8_t>(v >> 16);
    p[3] = static_cast<std::uint8_t>(v >> 24);
}

std::uint32_t get_u32(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

void put_u64(std::uint8_t* p, std::uint64_t v) noexcept {
    put_u32(p, static_cast<std::uint32_t>(v));
    put_u32(p + 4, static_cast<std::uint32_t>(v >> 32));
}

std::uint64_t get_u64(const std::uint8_t* p) noexcept {
    return static_cast<std::uint64_t>(get_u32(p)) |
           (static_cast<std::uint64_t>(get_u32(p + 4)) << 32);
}

#if defined(__linux__)
// Wait for `events` on `fd` until `deadline`. Returns 0 when the fd is ready
// (or hung up - the following syscall reports the real error), ETIMEDOUT on
// deadline, or the poll errno.
int wait_fd(int fd, short events, TimePoint deadline) noexcept {
    for (;;) {
        const TimePoint now = Clock::now();
        if (now >= deadline) return ETIMEDOUT;
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        pollfd p{};
        p.fd      = fd;
        p.events  = events;
        const int rc = ::poll(&p, 1, remaining < 1 ? 1 : static_cast<int>(remaining));
        if (rc < 0) {
            if (errno == EINTR) continue;
            return errno;
        }
        if (rc == 0) return ETIMEDOUT;
        return 0;
    }
}

int send_frame(int fd, const std::uint8_t* data, std::size_t n, TimePoint deadline) noexcept {
    std::size_t off = 0;
    while (off < n) {
        const int wait_err = wait_fd(fd, POLLOUT, deadline);
        if (wait_err != 0) return wait_err;
#if defined(MSG_NOSIGNAL)
        const ssize_t w = ::send(fd, data + off, n - off, MSG_NOSIGNAL);
#else
        const ssize_t w = ::send(fd, data + off, n - off, 0);
#endif
        if (w < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return errno;
        }
        if (w == 0) return EPIPE;
        off += static_cast<std::size_t>(w);
    }
    return 0;
}

int recv_frame(int fd, std::uint8_t* data, std::size_t n, TimePoint deadline) noexcept {
    std::size_t off = 0;
    while (off < n) {
        const int wait_err = wait_fd(fd, POLLIN, deadline);
        if (wait_err != 0) return wait_err;
        const ssize_t r = ::recv(fd, data + off, n - off, 0);
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return errno;
        }
        if (r == 0) return EPIPE; // peer closed mid-frame
        off += static_cast<std::size_t>(r);
    }
    return 0;
}

// Bounded AF_UNIX connect on a non-blocking fd.
//
// A listener whose accept backlog is full makes connect() fail with EAGAIN,
// and poll() then lies: it reports POLLOUT|POLLHUP with SO_ERROR == 0 while
// getpeername() still says ENOTCONN. So EAGAIN is retried in short slices
// until the deadline and never mistaken for a completed connection.
int connect_bounded(int fd, const sockaddr* addr, socklen_t addr_len,
                    TimePoint deadline) noexcept {
    for (;;) {
        if (::connect(fd, addr, addr_len) == 0) return 0;
        const int err = errno;
        if (err != EAGAIN && err != EINPROGRESS && err != EALREADY) return err;
        const TimePoint now = Clock::now();
        if (now >= deadline) return ETIMEDOUT;
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (err == EINPROGRESS || err == EALREADY) {
            const int wait_err = wait_fd(fd, POLLOUT, deadline);
            if (wait_err != 0) return wait_err;
            int so_error = 0;
            socklen_t len = sizeof(so_error);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &len) != 0) return errno;
            if (so_error != 0) return so_error;
            return 0;
        }
        // EAGAIN: backlog full. poll() cannot tell us when space frees up, so
        // wait a short slice and retry connect until the deadline.
        const int slice_ms =
            remaining < 10 ? static_cast<int>(remaining < 1 ? 1 : remaining) : 10;
        (void)::poll(nullptr, 0, slice_ms);
    }
}
#endif // __linux__

} // namespace

const char* hw_qos_kind_name(HwQosKind kind) noexcept {
    switch (kind) {
        case HwQosKind::Affinity: return "affinity";
        case HwQosKind::Uclamp: return "uclamp";
        case HwQosKind::DvfsHint: return "dvfs-hint";
    }
    return "unknown";
}

const char* hw_qos_disposition_name(HwQosDisposition disposition) noexcept {
    switch (disposition) {
        case HwQosDisposition::ProposalQueued: return "proposal-queued";
        case HwQosDisposition::ProposalRejected: return "proposal-rejected";
        case HwQosDisposition::Unsupported: return "unsupported";
    }
    return "unknown";
}

std::string_view hw_daemon_status_reason(HwDaemonStatus status) noexcept {
    switch (status) {
        case HwDaemonStatus::Ok: return {};
        case HwDaemonStatus::NoDataDaemonUnavailable: return kHwDaemonNoDataUnavailable;
        case HwDaemonStatus::NoDataPeerCredUnavailable:
            return kHwDaemonNoDataPeerCredUnavailable;
        case HwDaemonStatus::RedPeerCredMismatch: return kHwDaemonRedPeerCredMismatch;
        case HwDaemonStatus::RedProtocolError: return kHwDaemonRedProtocolError;
        case HwDaemonStatus::RedInvalidRequest: return kHwDaemonRedInvalidRequest;
        case HwDaemonStatus::RedReplyTooLarge: return kHwDaemonRedReplyTooLarge;
        case HwDaemonStatus::NoDataNonLinux: return kHwDaemonNoDataNonLinux;
    }
    return kHwDaemonNoDataUnavailable;
}

bool validate_hw_qos_request(const HwQosRequest& request) noexcept {
    switch (request.kind) {
        case HwQosKind::Affinity: return request.cpu_mask != 0;
        case HwQosKind::Uclamp:
            return request.uclamp_min <= request.uclamp_max &&
                   request.uclamp_max <= kHwQosUclampCeiling;
        case HwQosKind::DvfsHint:
            return request.dvfs_hint_khz <= kHwQosDvfsCeilingKhz;
    }
    return false;
}

std::uint32_t hw_qos_checksum(const std::uint8_t* bytes, std::size_t n) noexcept {
    std::uint32_t hash = 2166136261u; // FNV offset basis
    for (std::size_t i = 0; i < n; ++i) {
        hash ^= bytes[i];
        hash *= 16777619u; // FNV prime
    }
    return hash;
}

bool encode_hw_qos_request(const HwQosRequest& request, std::uint8_t* out,
                           std::size_t out_bytes) noexcept {
    if (out == nullptr || out_bytes < kHwQosRequestWireBytes) return false;
    std::memset(out, 0, kHwQosRequestWireBytes);
    put_u32(out + 0, kHwQosRequestMagic);
    put_u32(out + 4, kHwQosWireVersion);
    put_u32(out + 8, static_cast<std::uint32_t>(request.kind));
    // Protocol invariants: a proposal is always read-only. A caller cannot
    // clear these bits.
    put_u32(out + 12,
            request.flags | kHwQosFlagProposalOnly | kHwQosFlagReadOnly);
    put_u64(out + 16, request.request_id);
    put_u32(out + 24, request.cpu_mask);
    put_u32(out + 28, request.uclamp_min);
    put_u32(out + 32, request.uclamp_max);
    put_u32(out + 36, request.dvfs_hint_khz);
    put_u32(out + 40, hw_qos_checksum(out, 40));
    put_u32(out + 44, 0); // reserved, must stay zero
    return true;
}

bool decode_hw_qos_request(const std::uint8_t* in, std::size_t in_bytes,
                           HwQosRequest* out) noexcept {
    if (in == nullptr || out == nullptr || in_bytes < kHwQosRequestWireBytes) return false;
    if (get_u32(in + 0) != kHwQosRequestMagic) return false;
    if (get_u32(in + 4) != kHwQosWireVersion) return false;
    if (get_u32(in + 40) != hw_qos_checksum(in, 40)) return false;
    if (get_u32(in + 44) != 0) return false;
    const std::uint32_t flags = get_u32(in + 12);
    // The helper must refuse anything that is not a read-only proposal.
    if ((flags & kHwQosFlagProposalOnly) == 0 || (flags & kHwQosFlagReadOnly) == 0) {
        return false;
    }
    const std::uint32_t kind = get_u32(in + 8);
    if (kind != static_cast<std::uint32_t>(HwQosKind::Affinity) &&
        kind != static_cast<std::uint32_t>(HwQosKind::Uclamp) &&
        kind != static_cast<std::uint32_t>(HwQosKind::DvfsHint)) {
        return false;
    }
    HwQosRequest r{};
    r.kind          = static_cast<HwQosKind>(kind);
    r.flags         = flags;
    r.request_id    = get_u64(in + 16);
    r.cpu_mask      = get_u32(in + 24);
    r.uclamp_min    = get_u32(in + 28);
    r.uclamp_max    = get_u32(in + 32);
    r.dvfs_hint_khz = get_u32(in + 36);
    *out            = r;
    return true;
}

bool encode_hw_qos_reply(const HwDaemonReply& reply, std::uint8_t* out,
                         std::size_t out_bytes) noexcept {
    if (out == nullptr || out_bytes < kHwQosReplyWireBytes) return false;
    std::memset(out, 0, kHwQosReplyWireBytes);
    put_u32(out + 0, kHwQosReplyMagic);
    put_u32(out + 4, kHwQosWireVersion);
    put_u32(out + 8, static_cast<std::uint32_t>(reply.disposition));
    put_u32(out + 12, reply.daemon_detail);
    put_u64(out + 16, reply.request_id);
    put_u32(out + 24, 0); // reserved, must stay zero
    put_u32(out + 28, hw_qos_checksum(out, 28));
    return true;
}

bool decode_hw_qos_reply(const std::uint8_t* in, std::size_t in_bytes,
                         HwDaemonReply* out) noexcept {
    if (in == nullptr || out == nullptr || in_bytes < kHwQosReplyWireBytes) return false;
    if (get_u32(in + 0) != kHwQosReplyMagic) return false;
    if (get_u32(in + 4) != kHwQosWireVersion) return false;
    if (get_u32(in + 24) != 0) return false;
    if (get_u32(in + 28) != hw_qos_checksum(in, 28)) return false;
    const std::uint32_t disposition = get_u32(in + 8);
    if (disposition > static_cast<std::uint32_t>(HwQosDisposition::Unsupported)) {
        return false;
    }
    HwDaemonReply r{};
    r.disposition       = static_cast<HwQosDisposition>(disposition);
    r.daemon_detail     = get_u32(in + 12);
    r.request_id        = get_u64(in + 16);
    r.status            = HwDaemonStatus::Ok;
    r.reason            = {};
    r.proposal_accepted = r.disposition == HwQosDisposition::ProposalQueued;
    r.applied           = false; // only the privileged helper can apply
    r.sys_errno         = 0;
    *out                = r;
    return true;
}

HwDaemonStatus verify_peer_credential_snapshot(const HwDaemonPeer& observed,
                                              const HwDaemonPeerPolicy& policy,
                                              std::string_view* reason) noexcept {
    if (reason != nullptr) *reason = {};
    if (!observed.valid) {
        if (reason != nullptr) *reason = kHwDaemonNoDataPeerCredUnavailable;
        return HwDaemonStatus::NoDataPeerCredUnavailable;
    }
    const bool uid_ok = observed.uid == policy.expected_uid;
    const bool pid_ok = policy.expected_pid == 0 || observed.pid == policy.expected_pid;
    if (!uid_ok || !pid_ok) {
        if (reason != nullptr) *reason = kHwDaemonRedPeerCredMismatch;
        return HwDaemonStatus::RedPeerCredMismatch;
    }
    return HwDaemonStatus::Ok;
}

HwDaemonStatus verify_peer_credentials(int fd, const HwDaemonPeerPolicy& policy,
                                      HwDaemonPeer* peer,
                                      std::string_view* reason) noexcept {
    if (peer != nullptr) *peer = HwDaemonPeer{};
    if (reason != nullptr) *reason = {};
#if defined(__linux__)
    if (fd < 0) {
        if (reason != nullptr) *reason = kHwDaemonNoDataUnavailable;
        return HwDaemonStatus::NoDataDaemonUnavailable;
    }
    ucred cred{};
    socklen_t len = sizeof(cred);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 ||
        len != sizeof(cred)) {
        if (reason != nullptr) *reason = kHwDaemonNoDataPeerCredUnavailable;
        return HwDaemonStatus::NoDataPeerCredUnavailable;
    }
    HwDaemonPeer observed{};
    observed.uid   = static_cast<std::uint32_t>(cred.uid);
    observed.gid   = static_cast<std::uint32_t>(cred.gid);
    observed.pid   = static_cast<std::int32_t>(cred.pid);
    observed.valid = true;
    if (peer != nullptr) *peer = observed;
    return verify_peer_credential_snapshot(observed, policy, reason);
#else
    (void)fd;
    (void)policy;
    if (reason != nullptr) *reason = kHwDaemonNoDataNonLinux;
    return HwDaemonStatus::NoDataNonLinux;
#endif
}

// ----------------------------------------------------------------- client --

HwDaemonClient::HwDaemonClient(std::string socket_path, HwDaemonPeerPolicy policy)
    : policy_(policy) {
    connect(socket_path);
}

HwDaemonClient::HwDaemonClient(int connected_fd, HwDaemonPeerPolicy policy)
    : policy_(policy) {
    adopt_fd(connected_fd);
}

HwDaemonClient::~HwDaemonClient() { close(); }

HwDaemonClient::HwDaemonClient(HwDaemonClient&& other) noexcept
    : fd_(std::exchange(other.fd_, -1)),
      policy_(other.policy_),
      peer_(other.peer_),
      status_(std::exchange(other.status_, HwDaemonStatus::NoDataDaemonUnavailable)),
      reason_(std::exchange(other.reason_, kHwDaemonNoDataUnavailable)),
      sys_errno_(std::exchange(other.sys_errno_, 0)) {}

HwDaemonClient& HwDaemonClient::operator=(HwDaemonClient&& other) noexcept {
    if (this == &other) return *this;
    close();
    fd_        = std::exchange(other.fd_, -1);
    policy_    = other.policy_;
    peer_      = other.peer_;
    status_    = std::exchange(other.status_, HwDaemonStatus::NoDataDaemonUnavailable);
    reason_    = std::exchange(other.reason_, kHwDaemonNoDataUnavailable);
    sys_errno_ = std::exchange(other.sys_errno_, 0);
    return *this;
}

bool HwDaemonClient::connect(const std::string& socket_path,
                             const HwDaemonPeerPolicy& policy) {
    set_peer_policy(policy);
    return connect(socket_path);
}

bool HwDaemonClient::connect(const std::string& socket_path) {
    close();
#if defined(__linux__)
    sockaddr_un addr{};
    if (socket_path.empty() || socket_path.size() >= sizeof(addr.sun_path)) {
        status_    = HwDaemonStatus::RedInvalidRequest;
        reason_    = kHwDaemonRedInvalidRequest;
        sys_errno_ = ENAMETOOLONG;
        return false;
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        status_    = HwDaemonStatus::NoDataDaemonUnavailable;
        reason_    = kHwDaemonNoDataUnavailable;
        sys_errno_ = errno;
        return false;
    }
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, socket_path.c_str(), socket_path.size() + 1);
    const TimePoint deadline =
        Clock::now() + std::chrono::milliseconds(kHwDaemonConnectTimeoutMs);
    const int err = connect_bounded(fd, reinterpret_cast<const sockaddr*>(&addr),
                                   sizeof(addr), deadline);
    if (err != 0) {
        close_fd(fd);
        status_    = HwDaemonStatus::NoDataDaemonUnavailable;
        reason_    = kHwDaemonNoDataUnavailable;
        sys_errno_ = err;
        return false;
    }
    // The request/reply path is poll()+send/recv based: drop O_NONBLOCK again.
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    return adopt_fd(fd);
#else
    (void)socket_path;
    status_    = HwDaemonStatus::NoDataNonLinux;
    reason_    = kHwDaemonNoDataNonLinux;
    sys_errno_ = 0;
    return false;
#endif
}

bool HwDaemonClient::adopt_fd(int connected_fd) {
    close();
    if (connected_fd < 0) {
        status_    = HwDaemonStatus::NoDataDaemonUnavailable;
        reason_    = kHwDaemonNoDataUnavailable;
        sys_errno_ = 0;
        return false;
    }
    HwDaemonPeer    peer{};
    std::string_view reason{};
    const HwDaemonStatus st = verify_peer_credentials(connected_fd, policy_, &peer, &reason);
    peer_                   = peer;
    if (st != HwDaemonStatus::Ok) {
        close_fd(connected_fd); // ownership transferred: never leak on refusal
        status_    = st;
        reason_    = reason;
        sys_errno_ = st == HwDaemonStatus::RedPeerCredMismatch ? EPERM : 0;
        return false;
    }
    fd_        = connected_fd;
    status_    = HwDaemonStatus::Ok;
    reason_    = {};
    sys_errno_ = 0;
    return true;
}

void HwDaemonClient::set_peer_policy(const HwDaemonPeerPolicy& policy) noexcept {
    policy_ = policy;
}

HwDaemonPeerPolicy HwDaemonClient::peer_policy() const noexcept { return policy_; }

bool HwDaemonClient::connected() const noexcept { return fd_ >= 0; }

HwDaemonStatus HwDaemonClient::status() const noexcept { return status_; }

std::string_view HwDaemonClient::status_reason() const noexcept { return reason_; }

const HwDaemonPeer& HwDaemonClient::peer() const noexcept { return peer_; }

HwDaemonReply HwDaemonClient::propose(const HwQosRequest& request, int timeout_ms) noexcept {
    HwDaemonReply reply{};
    reply.request_id = request.request_id;
    reply.reason     = kHwDaemonNoDataUnavailable;

    if (!validate_hw_qos_request(request)) {
        reply.status = HwDaemonStatus::RedInvalidRequest;
        reply.reason = kHwDaemonRedInvalidRequest;
        return reply;
    }
    if (fd_ < 0 || status_ != HwDaemonStatus::Ok) {
        reply.status    = status_;
        reply.reason    = reason_.empty() ? kHwDaemonNoDataUnavailable : reason_;
        reply.sys_errno = sys_errno_;
        return reply;
    }

    std::uint8_t frame[kHwQosRequestWireBytes];
    if (!encode_hw_qos_request(request, frame, sizeof(frame))) {
        reply.status = HwDaemonStatus::RedInvalidRequest;
        reply.reason = kHwDaemonRedInvalidRequest;
        return reply;
    }

#if defined(__linux__)
    if (timeout_ms < 0) timeout_ms = 0;
    const TimePoint deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);

    int err = send_frame(fd_, frame, sizeof(frame), deadline);
    if (err == 0) {
        std::uint8_t reply_frame[kHwQosReplyWireBytes];
        err = recv_frame(fd_, reply_frame, sizeof(reply_frame), deadline);
        if (err == 0) {
            HwDaemonReply decoded{};
            if (!decode_hw_qos_reply(reply_frame, sizeof(reply_frame), &decoded) ||
                decoded.request_id != request.request_id) {
                close_with(HwDaemonStatus::RedProtocolError, kHwDaemonRedProtocolError, 0);
                reply.status = HwDaemonStatus::RedProtocolError;
                reply.reason = kHwDaemonRedProtocolError;
                return reply;
            }
            // The reply is one fixed frame. Extra bytes mean the daemon broke
            // framing: refuse with an explicit size error instead of silently
            // leaving them on the stream.
            std::uint8_t extra = 0;
            const ssize_t more = ::recv(fd_, &extra, 1, MSG_PEEK | MSG_DONTWAIT);
            if (more > 0) {
                close_with(HwDaemonStatus::RedReplyTooLarge, kHwDaemonRedReplyTooLarge,
                           EMSGSIZE);
                reply.status    = HwDaemonStatus::RedReplyTooLarge;
                reply.reason    = kHwDaemonRedReplyTooLarge;
                reply.sys_errno = EMSGSIZE;
                return reply;
            }
            decoded.applied = false; // invariant: never applied by this client
            return decoded;
        }
    }

    // Transport failure: a half-broken stream is unusable, close it.
    close_with(HwDaemonStatus::NoDataDaemonUnavailable, kHwDaemonNoDataUnavailable, err);
    reply.status    = HwDaemonStatus::NoDataDaemonUnavailable;
    reply.reason    = kHwDaemonNoDataUnavailable;
    reply.sys_errno = err;
    return reply;
#else
    (void)timeout_ms;
    reply.status = HwDaemonStatus::NoDataNonLinux;
    reply.reason = kHwDaemonNoDataNonLinux;
    return reply;
#endif
}

void HwDaemonClient::close() noexcept {
    close_fd(fd_);
    fd_        = -1;
    peer_      = HwDaemonPeer{};
    status_    = HwDaemonStatus::NoDataDaemonUnavailable;
    reason_    = kHwDaemonNoDataUnavailable;
    sys_errno_ = 0;
}

void HwDaemonClient::close_with(HwDaemonStatus status, std::string_view reason,
                                int sys_errno) noexcept {
    close_fd(fd_);
    fd_        = -1;
    status_    = status;
    reason_    = reason;
    sys_errno_ = sys_errno;
}

} // namespace cyber::hw
