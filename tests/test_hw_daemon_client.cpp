// SO_PEERCRED hardware-QoS daemon seam cut-wire (Plan 31 section 10.1,
// Wave 13 L13.6, REQ-31-58).
//
// Exercises include/cyber/hw_daemon_client.hpp against an in-process fake
// daemon over socketpair() and a real AF_UNIX listener under /tmp/opencode:
//   1. wire codec: byte-level magic, forced proposal/read-only flags,
//      checksum rejection;
//   2. absent socket      -> NODATA:daemon-unavailable (bounded, measured);
//   3. matching peer cred -> SO_PEERCRED verified (uid/pid) and a typed
//      request round-trips; the reply is never "applied";
//   4. mismatched uid/pid -> RED:peer-cred-mismatch and no request is sent;
//   5. unverifiable peer  -> NODATA:peer-cred-unavailable (a pipe, ENOTSOCK);
//   6. garbage / id-mismatched reply -> RED:protocol-error;
//   7. silent daemon      -> NODATA:daemon-unavailable with sys_errno
//      ETIMEDOUT, never a hang;
//   8. malformed request  -> RED:invalid-request, no daemon needed;
//   9. real same-uid UNIX socket under /tmp/opencode is accepted;
//  10. different-uid peer -> RED:peer-cred-mismatch. A real fork+setresuid
//      attempt is made first; without CAP_SETUID it is NODATA and the
//      credential-snapshot seam exercises the same fail-closed comparator;
//  11. framing: a truncated reply is typed (EPIPE), an oversized reply is
//      refused with an explicit size error (EMSGSIZE);
//  12. bounded connect: absent (ENOENT), stale (ECONNREFUSED) and full
//      backlog (ETIMEDOUT) all return promptly, elapsed time measured;
//  13. no privilege escalation: real/effective uid/gid unchanged across a
//      request (the grep proof that no setuid/setcap call exists lives in the
//      lane report);
//  14. no /dev/cpu msr fd is ever opened by the client.
//
// Build (private dir; this lane does not edit the Makefile - it already
// registers src/hw/hw_daemon_client.cpp in LIB_SRCS and
// $(BUILD_DIR)/test_hw_daemon_client in TEST_BINS):
//   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off
//       -Wall -Wextra -Werror -Iinclude
//       tests/test_hw_daemon_client.cpp src/hw/hw_daemon_client.cpp
//       -lpthread -o /tmp/opencode/w2hwd_build/test_hw_daemon_client

#include "cyber/hw_daemon_client.hpp"

#include "scratch_root.hpp"

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace hw = cyber::hw;

// The client proposes; it has no API that could actuate hardware directly.
// (Negative checks go through concepts: a requires-expression over a concrete
// type still hard-errors on a missing member, while a dependent type is a
// clean substitution failure.)
template <class T, class R>
concept CanApply = requires(T& c, const R& r) { c.apply(r); };
template <class T>
concept CanWriteMsr = requires(T& c) { c.write_msr(0u, 0u); };
template <class T>
concept CanSetAffinity = requires(T& c) { c.set_affinity(0u); };
template <class T>
concept CanWriteUclamp = requires(T& c) { c.write_uclamp(0u, 0u); };

static_assert(requires(hw::HwDaemonClient& c, const hw::HwQosRequest& r) { c.propose(r); });
static_assert(!CanApply<hw::HwDaemonClient, hw::HwQosRequest>);
static_assert(!CanWriteMsr<hw::HwDaemonClient>);
static_assert(!CanSetAffinity<hw::HwDaemonClient>);
static_assert(!CanWriteUclamp<hw::HwDaemonClient>);

namespace {

int g_passed = 0;
int g_failed = 0;
int g_nodata = 0;

void check(bool condition, const char* what) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", what);
    }
}

void check_reason(hw::HwDaemonStatus status, std::string_view reason, const char* what) {
    check(status == hw::HwDaemonStatus::NoDataDaemonUnavailable,
          (std::string(what) + ": status daemon-unavailable").c_str());
    check(reason == hw::kHwDaemonNoDataUnavailable,
          (std::string(what) + ": reason NODATA:daemon-unavailable").c_str());
}

bool read_exact(int fd, std::uint8_t* data, std::size_t n) {
    std::size_t off = 0;
    while (off < n) {
        const ssize_t r = ::recv(fd, data + off, n - off, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        off += static_cast<std::size_t>(r);
    }
    return true;
}

bool write_exact(int fd, const std::uint8_t* data, std::size_t n) {
    std::size_t off = 0;
    while (off < n) {
        const ssize_t w = ::send(fd, data + off, n - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        off += static_cast<std::size_t>(w);
    }
    return true;
}

// Number of open fds whose target lives under /dev/cpu (an MSR device would
// show up here). The client must never open one.
int count_dev_cpu_fds() {
    int count = 0;
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fd", ec)) {
        std::error_code link_ec;
        const auto target = std::filesystem::read_symlink(entry.path(), link_ec);
        if (!link_ec && target.string().rfind("/dev/cpu", 0) == 0) ++count;
    }
    return count;
}

hw::HwQosRequest uclamp_request(std::uint64_t id, std::uint32_t lo, std::uint32_t hi) {
    hw::HwQosRequest r{};
    r.kind       = hw::HwQosKind::Uclamp;
    r.request_id = id;
    r.uclamp_min = lo;
    r.uclamp_max = hi;
    return r;
}

std::string tmp_dir(const char* tag) {
    static test_support::ScratchRoot root;
    return (root.path() / (std::string("w2hwd_") + tag)).string();
}

// In-process fake privileged helper. It reads exactly one request frame,
// decodes it with the library codec, then writes one reply (or a deliberate
// framing violation).
enum class DaemonMode {
    Normal,    // one well-formed reply
    Garbage,   // 32 bytes of junk
    Silent,    // read the request, never answer
    Truncated, // half a reply, then close
    Oversized, // a valid reply frame followed by 32 extra bytes
};

struct FakeDaemon {
    int                           fd        = -1;
    int                           listen_fd = -1;
    std::string                   socket_path;
    std::thread                   worker;
    DaemonMode                    mode = DaemonMode::Normal;
    hw::HwQosRequest              seen{};
    bool                          decoded            = false;
    bool                          saw_proposal_flags = false;
    hw::HwQosDisposition          reply_disposition = hw::HwQosDisposition::ProposalQueued;
    std::uint32_t                 reply_detail = 7;
    std::uint64_t                 reply_id_bias = 0;

    void arm(int peer_fd) {
        fd = peer_fd;
        timeval tv{};
        tv.tv_sec = 2; // never let a broken test hang the suite
        (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    void start(int peer_fd) {
        arm(peer_fd);
        worker = std::thread([this] { run(); });
    }

    // Real AF_UNIX listener: bind a path, accept one connection, serve it.
    bool start_listening(const std::string& path) {
        socket_path = path;
        std::error_code ec;
        std::filesystem::create_directories(
            std::filesystem::path(path).parent_path(), ec);
        ::unlink(path.c_str());
        listen_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (listen_fd < 0) return false;
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        if (path.size() >= sizeof(addr.sun_path)) {
            ::close(listen_fd);
            listen_fd = -1;
            return false;
        }
        std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
        if (::bind(listen_fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(listen_fd, 1) != 0) {
            ::close(listen_fd);
            listen_fd = -1;
            return false;
        }
        worker = std::thread([this] {
            pollfd p{};
            p.fd     = listen_fd;
            p.events = POLLIN;
            if (::poll(&p, 1, 2000) <= 0) return; // bounded accept
            const int c = ::accept(listen_fd, nullptr, nullptr);
            if (c < 0) return;
            arm(c);
            run();
        });
        return true;
    }

    void join() {
        if (worker.joinable()) worker.join();
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
        if (listen_fd >= 0) {
            ::close(listen_fd);
            listen_fd = -1;
        }
        if (!socket_path.empty()) {
            ::unlink(socket_path.c_str());
            socket_path.clear();
        }
    }

    void run() {
        std::uint8_t frame[hw::kHwQosRequestWireBytes];
        if (!read_exact(fd, frame, sizeof(frame))) return;
        decoded = hw::decode_hw_qos_request(frame, sizeof(frame), &seen);
        saw_proposal_flags = decoded &&
                             (seen.flags & hw::kHwQosFlagProposalOnly) != 0 &&
                             (seen.flags & hw::kHwQosFlagReadOnly) != 0;
        if (mode == DaemonMode::Silent) {
            std::this_thread::sleep_for(std::chrono::milliseconds(120));
            return;
        }
        std::uint8_t out[2 * hw::kHwQosReplyWireBytes];
        if (mode == DaemonMode::Garbage) {
            std::memset(out, 0xAB, hw::kHwQosReplyWireBytes);
        } else {
            hw::HwDaemonReply reply{};
            reply.disposition   = reply_disposition;
            reply.request_id    = seen.request_id + reply_id_bias;
            reply.daemon_detail = reply_detail;
            if (!hw::encode_hw_qos_reply(reply, out, hw::kHwQosReplyWireBytes)) return;
        }
        if (mode == DaemonMode::Truncated) {
            (void)write_exact(fd, out, 10);
            (void)::shutdown(fd, SHUT_WR); // EOF after half a frame
            return;
        }
        if (mode == DaemonMode::Oversized) {
            std::memset(out + hw::kHwQosReplyWireBytes, 0xCD, hw::kHwQosReplyWireBytes);
            (void)write_exact(fd, out, sizeof(out));
            return;
        }
        (void)write_exact(fd, out, hw::kHwQosReplyWireBytes);
    }
};

int make_socketpair(int sv[2]) {
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    return 0;
}

hw::HwDaemonPeerPolicy matching_policy() {
    hw::HwDaemonPeerPolicy policy{};
    policy.expected_uid = static_cast<std::uint32_t>(::geteuid());
    policy.expected_pid = static_cast<std::int32_t>(::getpid());
    return policy;
}

/* ------------------------------------------------------------- [1] codec -- */

void test_wire_codec() {
    std::printf("\n[1] wire codec\n");
    const hw::HwQosRequest request = uclamp_request(0x1234u, 128u, 768u);
    std::uint8_t frame[hw::kHwQosRequestWireBytes]{};
    check(hw::encode_hw_qos_request(request, frame, sizeof(frame)), "request encodes");

    // Byte-level check independent of the codec's own endian helpers.
    check(frame[0] == 'H' && frame[1] == 'W' && frame[2] == 'Q' && frame[3] == '1',
          "request magic is HWQ1 on the wire");

    hw::HwQosRequest decoded{};
    check(hw::decode_hw_qos_request(frame, sizeof(frame), &decoded), "request decodes");
    check(decoded.kind == hw::HwQosKind::Uclamp, "kind round-trips");
    check(decoded.request_id == 0x1234u, "request id round-trips");
    check(decoded.uclamp_min == 128u && decoded.uclamp_max == 768u, "uclamp round-trips");
    check((decoded.flags & hw::kHwQosFlagProposalOnly) != 0,
          "proposal-only flag is forced by the encoder");
    check((decoded.flags & hw::kHwQosFlagReadOnly) != 0,
          "read-only flag is forced by the encoder");

    frame[28] ^= 0xFFu; // corrupt a payload byte
    check(!hw::decode_hw_qos_request(frame, sizeof(frame), &decoded),
          "checksum rejects a corrupted request");
    frame[28] ^= 0xFFu;

    hw::HwDaemonReply reply{};
    reply.disposition   = hw::HwQosDisposition::ProposalQueued;
    reply.request_id    = 0x99u;
    reply.daemon_detail = 3u;
    std::uint8_t rframe[hw::kHwQosReplyWireBytes]{};
    check(hw::encode_hw_qos_reply(reply, rframe, sizeof(rframe)), "reply encodes");
    hw::HwDaemonReply rdecoded{};
    check(hw::decode_hw_qos_reply(rframe, sizeof(rframe), &rdecoded), "reply decodes");
    check(rdecoded.status == hw::HwDaemonStatus::Ok, "decoded reply is Ok");
    check(rdecoded.proposal_accepted, "queued disposition means accepted");
    check(!rdecoded.applied, "a queued proposal is never reported applied");
    check(rdecoded.request_id == 0x99u && rdecoded.daemon_detail == 3u,
          "reply fields round-trip");

    rframe[28] ^= 0x01u;
    check(!hw::decode_hw_qos_reply(rframe, sizeof(rframe), &rdecoded),
          "checksum rejects a corrupted reply");
}

/* -------------------------------------------------- [2] absent daemon ---- */

void test_absent_daemon() {
    std::printf("\n[2] absent daemon socket\n");
    const std::string path = tmp_dir("absent") + "/hw_qos.sock";
    hw::HwDaemonClient client;
    check(!client.connect(path), "connect to an absent socket fails");
    check(client.status() == hw::HwDaemonStatus::NoDataDaemonUnavailable,
          "absent socket is NODATA:daemon-unavailable");
    check(client.status_reason() == hw::kHwDaemonNoDataUnavailable,
          "absent socket reason literal");
    check(client.connected() == false, "absent socket leaves the client disconnected");

    const hw::HwDaemonReply reply = client.propose(uclamp_request(1u, 0u, 512u));
    check_reason(reply.status, reply.reason, "propose without a daemon");
    check(reply.sys_errno == ENOENT, "absent socket carries ENOENT");
    check(!reply.applied, "propose without a daemon is never applied");
    ++g_nodata;
}

/* ------------------------------------- [3] matching peer + round-trip ---- */

void test_peer_matching_roundtrip() {
    std::printf("\n[3] matching peer cred + proposal round-trip\n");
    int sv[2] = {-1, -1};
    check(make_socketpair(sv) == 0, "socketpair");
    if (sv[0] < 0) return;

    FakeDaemon daemon;
    daemon.start(sv[1]);

    const int msr_fds_before = count_dev_cpu_fds();

    hw::HwDaemonClient client(sv[0], matching_policy());
    check(client.connected(), "matching peer is accepted");
    check(client.status() == hw::HwDaemonStatus::Ok, "matching peer status is Ok");
    check(client.peer().valid, "peer credentials were read via SO_PEERCRED");
    check(client.peer().uid == static_cast<std::uint32_t>(::geteuid()),
          "peer uid matches the observed process uid");
    check(client.peer().pid == static_cast<std::int32_t>(::getpid()),
          "peer pid matches the observed process pid");

    const hw::HwQosRequest request = uclamp_request(0xA5A5u, 256u, 1024u);
    const hw::HwDaemonReply reply  = client.propose(request, 1000);
    check(reply.status == hw::HwDaemonStatus::Ok, "round-trip status is Ok");
    check(reply.reason.empty(), "round-trip has no failure reason");
    check(reply.proposal_accepted, "daemon accepted the proposal");
    check(!reply.applied, "round-trip is never applied by the client");
    check(reply.request_id == request.request_id, "reply echoes the request id");
    check(reply.disposition == hw::HwQosDisposition::ProposalQueued,
          "reply disposition is proposal-queued");

    daemon.join();
    check(daemon.decoded, "fake daemon decoded the request frame");
    check(daemon.saw_proposal_flags, "request carried proposal-only + read-only flags");
    check(daemon.seen.kind == hw::HwQosKind::Uclamp, "daemon saw the typed kind");
    check(daemon.seen.uclamp_min == 256u && daemon.seen.uclamp_max == 1024u,
          "daemon saw the typed payload");
    check(daemon.seen.request_id == request.request_id, "daemon saw the request id");

    const int msr_fds_after = count_dev_cpu_fds();
    check(msr_fds_before == 0 && msr_fds_after == 0,
          "the client never opens a /dev/cpu msr fd");
}

/* ------------------------------------------------ [4] peer mismatch ----- */

void test_peer_mismatch() {
    std::printf("\n[4] peer credential mismatch\n");

    // (a) uid mismatch.
    {
        int sv[2] = {-1, -1};
        check(make_socketpair(sv) == 0, "socketpair (uid)");
        hw::HwDaemonPeerPolicy policy = matching_policy();
        policy.expected_uid += 1u;
        hw::HwDaemonClient client(sv[0], policy);
        check(!client.connected(), "uid mismatch is refused");
        check(client.status() == hw::HwDaemonStatus::RedPeerCredMismatch,
              "uid mismatch is RED:peer-cred-mismatch");
        check(client.status_reason() == hw::kHwDaemonRedPeerCredMismatch,
              "uid mismatch reason literal");
        check(client.peer().valid &&
                  client.peer().uid == static_cast<std::uint32_t>(::geteuid()),
              "observed uid is reported, not the expected one");
        const hw::HwDaemonReply reply = client.propose(uclamp_request(2u, 0u, 10u));
        check(reply.status == hw::HwDaemonStatus::RedPeerCredMismatch,
              "propose on a refused peer stays RED:peer-cred-mismatch");
        check(!reply.applied, "refused propose is never applied");
        std::uint8_t buf[8];
        const ssize_t n = ::recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
        check(n <= 0, "no request bytes are ever sent to a mismatched peer");
        ::close(sv[1]);
    }

    // (b) pid mismatch.
    {
        int sv[2] = {-1, -1};
        check(make_socketpair(sv) == 0, "socketpair (pid)");
        hw::HwDaemonPeerPolicy policy = matching_policy();
        policy.expected_pid += 1;
        hw::HwDaemonClient client(sv[0], policy);
        check(!client.connected(), "pid mismatch is refused");
        check(client.status() == hw::HwDaemonStatus::RedPeerCredMismatch,
              "pid mismatch is RED:peer-cred-mismatch");
        ::close(sv[1]);
    }
}

/* ------------------------------------------- [5] unverifiable peer ------ */

void test_peer_unverifiable() {
    std::printf("\n[5] unverifiable peer (not a socket)\n");
    int p[2] = {-1, -1};
    check(::pipe(p) == 0, "pipe");
    hw::HwDaemonClient client(p[0], matching_policy());
    check(!client.connected(), "a pipe is not an acceptable peer");
    check(client.status() == hw::HwDaemonStatus::NoDataPeerCredUnavailable,
          "getsockopt failure is NODATA:peer-cred-unavailable");
    check(client.status_reason() == hw::kHwDaemonNoDataPeerCredUnavailable,
          "unverifiable peer reason literal");
    ::close(p[1]);
    ++g_nodata;
}

/* ------------------------------------------------- [6] protocol error --- */

void test_protocol_errors() {
    std::printf("\n[6] protocol errors\n");

    // (a) garbage reply.
    {
        int sv[2] = {-1, -1};
        check(make_socketpair(sv) == 0, "socketpair (garbage)");
        FakeDaemon daemon;
        daemon.mode = DaemonMode::Garbage;
        daemon.start(sv[1]);
        hw::HwDaemonClient client(sv[0], matching_policy());
        const hw::HwDaemonReply reply = client.propose(uclamp_request(3u, 0u, 10u), 1000);
        check(reply.status == hw::HwDaemonStatus::RedProtocolError,
              "garbage reply is RED:protocol-error");
        check(reply.reason == hw::kHwDaemonRedProtocolError, "garbage reply reason literal");
        check(!reply.applied, "garbage reply is never applied");
        check(!client.connected(), "a protocol error closes the stream");
        daemon.join();
    }

    // (b) reply for a different request id.
    {
        int sv[2] = {-1, -1};
        check(make_socketpair(sv) == 0, "socketpair (id mismatch)");
        FakeDaemon daemon;
        daemon.reply_id_bias = 1;
        daemon.start(sv[1]);
        hw::HwDaemonClient client(sv[0], matching_policy());
        const hw::HwDaemonReply reply = client.propose(uclamp_request(4u, 0u, 10u), 1000);
        check(reply.status == hw::HwDaemonStatus::RedProtocolError,
              "id-mismatched reply is RED:protocol-error");
        daemon.join();
    }
}

/* ------------------------------------------------------ [7] timeout ----- */

void test_timeout() {
    std::printf("\n[7] silent daemon timeout\n");
    int sv[2] = {-1, -1};
    check(make_socketpair(sv) == 0, "socketpair (timeout)");
    FakeDaemon daemon;
    daemon.mode = DaemonMode::Silent;
    daemon.start(sv[1]);
    hw::HwDaemonClient client(sv[0], matching_policy());
    const hw::HwDaemonReply reply = client.propose(uclamp_request(5u, 0u, 10u), 40);
    check(reply.status == hw::HwDaemonStatus::NoDataDaemonUnavailable,
          "silent daemon is NODATA:daemon-unavailable");
    check(reply.sys_errno == ETIMEDOUT, "silent daemon carries ETIMEDOUT");
    check(!reply.applied, "timed-out proposal is never applied");
    check(!client.connected(), "a timeout closes the stream");
    daemon.join();
    ++g_nodata;
}

/* ------------------------------------------------- [8] invalid request -- */

void test_invalid_request() {
    std::printf("\n[8] malformed request\n");
    hw::HwDaemonClient client; // no daemon needed: validation happens first
    check(!hw::validate_hw_qos_request(uclamp_request(6u, 900u, 100u)),
          "uclamp_min > uclamp_max is invalid");
    check(!hw::validate_hw_qos_request(uclamp_request(6u, 0u, 1025u)),
          "uclamp above 1024 is invalid");
    hw::HwQosRequest affinity{};
    affinity.kind = hw::HwQosKind::Affinity;
    check(!hw::validate_hw_qos_request(affinity), "empty affinity mask is invalid");
    hw::HwQosRequest dvfs{};
    dvfs.kind          = hw::HwQosKind::DvfsHint;
    dvfs.dvfs_hint_khz = hw::kHwQosDvfsCeilingKhz + 1u;
    check(!hw::validate_hw_qos_request(dvfs), "dvfs above the ceiling is invalid");
    const hw::HwDaemonReply reply = client.propose(uclamp_request(6u, 900u, 100u));
    check(reply.status == hw::HwDaemonStatus::RedInvalidRequest,
          "malformed request is RED:invalid-request");
    check(reply.reason == hw::kHwDaemonRedInvalidRequest, "invalid request reason literal");
    check(!reply.applied, "invalid request is never applied");
}

/* ------------------------------------ [9] real same-uid UNIX socket ---- */

void test_unix_socket_same_uid() {
    std::printf("\n[9] real same-uid UNIX socket under the scratch root\n");
    FakeDaemon daemon;
    const std::string path = tmp_dir("sameuid") + "/hw_qos.sock";
    check(daemon.start_listening(path), "listener bound under the scratch root");
    hw::HwDaemonClient client;
    check(client.connect(path, matching_policy()),
          "connect to a same-uid UNIX socket is accepted");
    check(client.status() == hw::HwDaemonStatus::Ok, "same-uid socket status is Ok");
    check(client.peer().valid &&
              client.peer().uid == static_cast<std::uint32_t>(::geteuid()) &&
              client.peer().pid == static_cast<std::int32_t>(::getpid()),
          "SO_PEERCRED reports this process uid/pid");

    const hw::HwQosRequest request = uclamp_request(0x5151u, 64u, 512u);
    const hw::HwDaemonReply reply  = client.propose(request, 1000);
    check(reply.status == hw::HwDaemonStatus::Ok, "real-socket round-trip is Ok");
    check(reply.request_id == request.request_id, "real socket echoes the request id");
    check(reply.disposition == hw::HwQosDisposition::ProposalQueued,
          "real socket reply is proposal-queued");
    daemon.join();
    check(daemon.decoded && daemon.seen.request_id == request.request_id,
          "real-socket daemon saw the exact request");
}

/* ------------------------------------------ [10] different uid --------- */

void test_peer_different_uid() {
    std::printf("\n[10] different-uid peer is refused\n");

    // Real attempt. Changing uid needs CAP_SETUID (root); when it works the
    // child connects as the new uid and the parent must refuse it.
    bool real_attempt_done = false;
    {
        const std::string dir  = tmp_dir("uid");
        const std::string path = dir + "/hw_uid.sock";
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        ::unlink(path.c_str());
        const int ls = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
        if (ls >= 0 &&
            ::bind(ls, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0 &&
            ::listen(ls, 4) == 0) {
            ::chmod(path.c_str(), 0777); // a foreign uid must be able to connect
            const pid_t child = ::fork();
            if (child == 0) {
                if (::setresuid(65534, 65534, 65534) != 0) ::_exit(77);
                const int c = ::socket(AF_UNIX, SOCK_STREAM, 0);
                if (c < 0) ::_exit(1);
                ::_exit(::connect(c, reinterpret_cast<const sockaddr*>(&addr),
                                  sizeof(addr)) == 0
                           ? 0
                           : 1);
            }
            pollfd p{};
            p.fd     = ls;
            p.events = POLLIN;
            const int pr = ::poll(&p, 1, 400);
            int wstatus = 0;
            if (pr > 0) {
                const int c = ::accept(ls, nullptr, nullptr);
                hw::HwDaemonPeerPolicy policy{};
                policy.expected_uid = static_cast<std::uint32_t>(::geteuid());
                hw::HwDaemonPeer peer{};
                std::string_view reason{};
                const hw::HwDaemonStatus st =
                    hw::verify_peer_credentials(c, policy, &peer, &reason);
                check(st == hw::HwDaemonStatus::RedPeerCredMismatch,
                      "real different-uid peer is RED:peer-cred-mismatch");
                check(peer.valid && peer.uid == 65534u,
                      "observed peer uid is the different uid, not the policy's");
                check(reason == hw::kHwDaemonRedPeerCredMismatch,
                      "different-uid reason literal");
                ::close(c);
                real_attempt_done = true;
            }
            (void)::waitpid(child, &wstatus, 0);
            if (!real_attempt_done) {
                if (WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 77) {
                    std::printf(
                        "  NODATA:setresuid-not-permitted (no CAP_SETUID) - using the "
                        "credential-snapshot seam\n");
                    ++g_nodata;
                } else {
                    check(false, "real different-uid peer attempt did not connect");
                }
            }
        }
        if (ls >= 0) ::close(ls);
        ::unlink(path.c_str());
    }

    // Seam fallback: the exact comparator verify_peer_credentials() uses, fed
    // an injected SO_PEERCRED-shaped snapshot.
    hw::HwDaemonPeer observed{};
    observed.uid   = static_cast<std::uint32_t>(::geteuid());
    observed.gid   = static_cast<std::uint32_t>(::getegid());
    observed.pid   = static_cast<std::int32_t>(::getpid());
    observed.valid = true;
    std::string_view reason{};
    hw::HwDaemonPeerPolicy policy{};
    policy.expected_uid = observed.uid + 1u;
    check(hw::verify_peer_credential_snapshot(observed, policy, &reason) ==
              hw::HwDaemonStatus::RedPeerCredMismatch,
          "injected different uid is RED:peer-cred-mismatch");
    check(reason == hw::kHwDaemonRedPeerCredMismatch,
          "injected mismatch reason literal");
    policy.expected_uid = observed.uid;
    policy.expected_pid = observed.pid;
    reason              = "sentinel";
    check(hw::verify_peer_credential_snapshot(observed, policy, &reason) ==
              hw::HwDaemonStatus::Ok &&
              reason.empty(),
          "matching snapshot is accepted and clears the reason");
    hw::HwDaemonPeer invalid{};
    check(hw::verify_peer_credential_snapshot(invalid, policy, &reason) ==
              hw::HwDaemonStatus::NoDataPeerCredUnavailable,
          "an invalid snapshot is NODATA:peer-cred-unavailable");
}

/* ----------------------------------------------- [11] framing ---------- */

void test_framing() {
    std::printf("\n[11] reply framing\n");

    // (a) truncated reply: half a frame then EOF is typed, never a hang.
    {
        int sv[2] = {-1, -1};
        check(make_socketpair(sv) == 0, "socketpair (truncated)");
        FakeDaemon daemon;
        daemon.mode = DaemonMode::Truncated;
        daemon.start(sv[1]);
        hw::HwDaemonClient client(sv[0], matching_policy());
        const auto t0               = std::chrono::steady_clock::now();
        const hw::HwDaemonReply reply = client.propose(uclamp_request(7u, 0u, 10u), 1000);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
        check(reply.status == hw::HwDaemonStatus::NoDataDaemonUnavailable,
              "truncated reply is typed NODATA:daemon-unavailable");
        check(reply.reason == hw::kHwDaemonNoDataUnavailable,
              "truncated reply reason literal");
        check(reply.sys_errno == EPIPE, "truncated reply carries EPIPE");
        check(!reply.applied, "truncated reply is never applied");
        check(!client.connected(), "truncated stream is closed");
        check(ms < 1000, "truncated reply returns promptly");
        daemon.join();
        ++g_nodata;
    }

    // (b) reply larger than the fixed frame cap: explicit size error.
    {
        int sv[2] = {-1, -1};
        check(make_socketpair(sv) == 0, "socketpair (oversized)");
        FakeDaemon daemon;
        daemon.mode = DaemonMode::Oversized;
        daemon.start(sv[1]);
        hw::HwDaemonClient client(sv[0], matching_policy());
        const hw::HwDaemonReply reply = client.propose(uclamp_request(8u, 0u, 10u), 1000);
        check(reply.status == hw::HwDaemonStatus::RedReplyTooLarge,
              "oversized reply is RED:reply-too-large");
        check(reply.reason == hw::kHwDaemonRedReplyTooLarge,
              "oversized reply reason literal");
        check(reply.sys_errno == EMSGSIZE, "oversized reply carries EMSGSIZE");
        check(hw::hw_daemon_status_reason(hw::HwDaemonStatus::RedReplyTooLarge) ==
                  hw::kHwDaemonRedReplyTooLarge,
              "status-to-reason mapping covers the size error");
        check(!reply.applied, "oversized reply is never applied");
        check(!client.connected(), "oversized stream is closed");
        daemon.join();
    }
}

/* ------------------------------------------- [12] bounded connect ------ */

void test_bounded_connect() {
    std::printf("\n[12] bounded connect\n");
    using Clock = std::chrono::steady_clock;
    const std::string dir = tmp_dir("connect");
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);

    // (a) absent path: immediate ENOENT.
    {
        hw::HwDaemonClient client;
        const auto t0 = Clock::now();
        const bool ok = client.connect(dir + "/missing.sock");
        const auto ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
        check(!ok, "absent path fails");
        const auto reply = client.propose(uclamp_request(9u, 0u, 10u));
        check(reply.sys_errno == ENOENT, "absent path carries ENOENT");
        check(ms < 1000, "absent path connect is prompt");
        ++g_nodata;
    }

    // (b) stale socket file (bound, never listened): ECONNREFUSED, not a hang.
    {
        const std::string path = dir + "/stale.sock";
        ::unlink(path.c_str());
        const int s = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
        check(s >= 0 && ::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0,
              "stale socket bound");
        hw::HwDaemonClient client;
        const auto t0 = Clock::now();
        const bool ok = client.connect(path);
        const auto ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
        check(!ok, "stale socket connect fails");
        const auto reply = client.propose(uclamp_request(10u, 0u, 10u));
        check(reply.sys_errno == ECONNREFUSED, "stale socket carries ECONNREFUSED");
        check(ms < 1000, "stale socket connect is prompt");
        if (s >= 0) ::close(s);
        ::unlink(path.c_str());
        ++g_nodata;
    }

    // (c) listener with a full accept backlog: bounded ETIMEDOUT, never a hang.
    {
        const std::string path = dir + "/full.sock";
        ::unlink(path.c_str());
        const int ls = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
        bool ready = false;
        if (ls >= 0 &&
            ::bind(ls, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0 &&
            ::listen(ls, 1) == 0) {
            std::vector<int> fillers;
            bool backlog_full = false;
            for (int i = 0; i < 16 && !backlog_full; ++i) {
                const int c = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                if (c < 0) break;
                if (::connect(c, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) {
                    fillers.push_back(c); // queued, never accepted
                } else if (errno == EAGAIN) {
                    ::close(c);
                    backlog_full = true;
                } else {
                    ::close(c);
                    break;
                }
            }
            if (backlog_full) {
                ready = true;
                hw::HwDaemonClient client;
                const auto t0 = Clock::now();
                const bool ok = client.connect(path);
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    Clock::now() - t0)
                                    .count();
                check(!ok, "full backlog connect fails");
                const auto reply = client.propose(uclamp_request(11u, 0u, 10u));
                check(reply.status == hw::HwDaemonStatus::NoDataDaemonUnavailable,
                      "full backlog is NODATA:daemon-unavailable");
                check(reply.sys_errno == ETIMEDOUT,
                      "full backlog surfaces ETIMEDOUT, not EAGAIN");
                check(ms >= hw::kHwDaemonConnectTimeoutMs - 1 && ms < 3000,
                      "connect is bounded by kHwDaemonConnectTimeoutMs");
            }
            for (const int c : fillers) ::close(c);
        }
        if (ls >= 0) ::close(ls);
        ::unlink(path.c_str());
        if (!ready) {
            std::printf("  NODATA:backlog-not-full - bounded-timeout case skipped\n");
            ++g_nodata;
        }
    }
}

/* ------------------------------------ [13] no privilege escalation ----- */

void test_no_privilege_escalation() {
    std::printf("\n[13] no privilege escalation\n");
    const uid_t uid = ::getuid();
    const uid_t euid = ::geteuid();
    const gid_t gid = ::getgid();
    const gid_t egid = ::getegid();
    int sv[2] = {-1, -1};
    check(make_socketpair(sv) == 0, "socketpair (privilege)");
    FakeDaemon daemon;
    daemon.start(sv[1]);
    hw::HwDaemonClient client(sv[0], matching_policy());
    const hw::HwDaemonReply reply = client.propose(uclamp_request(12u, 0u, 10u), 1000);
    check(reply.status == hw::HwDaemonStatus::Ok, "request completes");
    check(::getuid() == uid && ::geteuid() == euid,
          "real/effective uid unchanged across a request");
    check(::getgid() == gid && ::getegid() == egid,
          "real/effective gid unchanged across a request");
    daemon.join();
}

} // namespace

int main() {
    std::printf("P31-L13.6 hardware-QoS daemon seam (SO_PEERCRED)\n");
    test_wire_codec();
    test_absent_daemon();
    test_peer_matching_roundtrip();
    test_peer_mismatch();
    test_peer_unverifiable();
    test_protocol_errors();
    test_timeout();
    test_invalid_request();
    test_unix_socket_same_uid();
    test_peer_different_uid();
    test_framing();
    test_bounded_connect();
    test_no_privilege_escalation();
    std::printf("\nSUMMARY passed=%d failed=%d nodata=%d\n", g_passed, g_failed, g_nodata);
    return g_failed == 0 ? 0 : 1;
}
