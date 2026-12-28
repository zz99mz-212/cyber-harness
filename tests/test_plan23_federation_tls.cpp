/*
 * Plan 23 federation authority + TLS/mTLS tests (standalone main; no
 * build-file edits).
 *
 * Registration hooks for the integrator (deliberately not applied here):
 *   Makefile TEST_BINS += $(BUILD_DIR)/test_plan23_federation_tls
 *   (no LIB_SRCS change: both modules are header-only)
 *
 * Manual build:
 *   g++ -std=c++23 -O2 -Wall -Wextra -Werror -Iinclude -Itests \
 *       tests/test_plan23_federation_tls.cpp -Lbuild -lcyber_harness \
 *       -lssl -lcrypto -lpthread -Wl,-rpath,"$PWD/build" \
 *       -o /tmp/cyber_harness_test_plan23_federation_tls
 *
 * The TLS half generates a throwaway PKI with the openssl CLI inside a
 * per-process scratch directory (CA1 trusted, CA2 untrusted, server/client
 * leaves, an expired leaf and a self-signed leaf) and runs a real loopback
 * TLS handshake for every case. Negative controls assert that verification
 * failures are refused: wrong CA, expired certificate, hostname mismatch,
 * self-signed server, missing client certificate under mTLS, client
 * certificate from the wrong CA, tampered material, key/cert mismatch and a
 * protocol-version floor. There is no plaintext fallback and no
 * SSL_VERIFY_NONE path anywhere in the module.
 *
 * The federation half signs real authority proofs with the U22 operator key
 * (a throwaway 0600 key file in the scratch root) and checks signature
 * tamper, field tamper, expiry, not-yet-valid, authority/session/role
 * mismatch, nonce replay, epoch rollback, peer-identity binding, key absence
 * and registry-level duplicate-authority / self-promotion refusals.
 */

#include "cyber/auth_sign.hpp"
#include "cyber/mcp_federation.hpp"
#include "cyber/tls_transport.hpp"

#include "scratch_root.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>

namespace {

int g_checks   = 0;
int g_failures = 0;

#define CHECK(cond)                                                             \
    do {                                                                        \
        ++g_checks;                                                             \
        if (!(cond)) {                                                          \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_failures;                                                       \
        }                                                                       \
    } while (0)

#define CHECK_EQ(a, b)                                                          \
    do {                                                                        \
        ++g_checks;                                                             \
        const auto va_ = (a);                                                   \
        const auto vb_ = (b);                                                   \
        if (!(va_ == vb_)) {                                                     \
            std::fprintf(stderr, "FAIL %s:%d: %s == %s\n", __FILE__, __LINE__,   \
                         #a, #b);                                               \
            ++g_failures;                                                       \
        }                                                                       \
    } while (0)

bool run_shell(const std::string& command) {
    const int rc = std::system(command.c_str());
    if (rc != 0) std::fprintf(stderr, "command failed (rc=%d): %s\n", rc, command.c_str());
    return rc == 0;
}

std::string read_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

bool write_text(const std::string& path, const std::string& text, mode_t mode = 0644) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out << text;
    out.close();
    return ::chmod(path.c_str(), mode) == 0;
}

/* SHA-256 fingerprint of a PEM certificate as 64 lowercase hex chars. The
 * oracle is the openssl CLI, independent of the code under test. */
std::string cert_sha256(const std::string& pem) {
    const std::string cmd =
        "openssl x509 -in '" + pem + "' -noout -fingerprint -sha256 2>/dev/null";
    FILE* pipe = ::popen(cmd.c_str(), "r");
    if (pipe == nullptr) return {};
    char line[512] = {};
    std::string out;
    if (std::fgets(line, sizeof line, pipe) != nullptr) {
        const std::string text(line);
        const size_t eq = text.find('=');
        if (eq != std::string::npos) {
            for (size_t i = eq + 1; i < text.size(); ++i) {
                char c = text[i];
                if (c == ':' || c == '\n' || c == '\r') continue;
                if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
                out.push_back(c);
            }
        }
    }
    (void)::pclose(pipe);
    return out;
}

/* ------------------------------------------------------------- test PKI --- */

struct TestPki {
    std::string dir;
    std::string ca1, ca1_key, ca2, ca2_key;
    std::string server, server_key;
    std::string client, client_key;
    std::string client_wrong_ca, client_wrong_ca_key;
    std::string server_expired;
    std::string server_self, server_self_key;

    bool generate(const std::string& root) {
        dir = root + "/pki";
        if (!run_shell("mkdir -p '" + dir + "/newcerts'")) return false;
        const std::string ext = dir + "/ext.cnf";
        if (!write_text(ext,
                        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
                        "basicConstraints=CA:FALSE\n"
                        "keyUsage=digitalSignature,keyEncipherment\n"
                        "extendedKeyUsage=serverAuth,clientAuth\n")) {
            return false;
        }
        const std::string client_ext = dir + "/client_ext.cnf";
        if (!write_text(client_ext,
                        "basicConstraints=CA:FALSE\n"
                        "keyUsage=digitalSignature\n"
                        "extendedKeyUsage=clientAuth\n")) {
            return false;
        }
        ca1             = dir + "/ca1.pem";
        ca1_key         = dir + "/ca1.key";
        ca2             = dir + "/ca2.pem";
        ca2_key         = dir + "/ca2.key";
        server          = dir + "/server.pem";
        server_key      = dir + "/server.key";
        client          = dir + "/client.pem";
        client_key      = dir + "/client.key";
        client_wrong_ca = dir + "/client_ca2.pem";
        client_wrong_ca_key = dir + "/client_ca2.key";
        server_expired  = dir + "/server_expired.pem";
        server_self     = dir + "/server_self.pem";
        server_self_key = dir + "/server_self.key";

        const auto ca = [&](const std::string& name, const std::string& key,
                            const std::string& pem) {
            return run_shell("openssl req -x509 -newkey rsa:2048 -nodes -keyout '" + key +
                             "' -out '" + pem + "' -days 2 -sha256 -subj '/CN=" + name +
                             "' 2>/dev/null");
        };
        if (!ca("cyber test CA 1", ca1_key, ca1)) return false;
        if (!ca("cyber test CA 2 untrusted", ca2_key, ca2)) return false;

        const auto leaf = [&](const std::string& cn, const std::string& key,
                              const std::string& csr, const std::string& ca_pem,
                              const std::string& ca_key_pem, const std::string& out,
                              const std::string& ext_file) {
            if (!run_shell("openssl req -newkey rsa:2048 -nodes -keyout '" + key +
                           "' -out '" + csr + "' -subj '/CN=" + cn + "' 2>/dev/null")) {
                return false;
            }
            return run_shell("openssl x509 -req -in '" + csr + "' -CA '" + ca_pem +
                             "' -CAkey '" + ca_key_pem + "' -CAcreateserial -out '" + out +
                             "' -days 2 -sha256 -extfile '" + ext_file + "' 2>/dev/null");
        };
        if (!leaf("localhost", server_key, dir + "/server.csr", ca1, ca1_key, server, ext)) {
            return false;
        }
        if (!leaf("subordinate-1", client_key, dir + "/client.csr", ca1, ca1_key, client,
                  client_ext)) {
            return false;
        }
        if (!leaf("rogue-client", client_wrong_ca_key, dir + "/client2.csr", ca2, ca2_key,
                  client_wrong_ca, client_ext)) {
            return false;
        }
        if (!run_shell("openssl req -x509 -newkey rsa:2048 -nodes -keyout '" +
                       server_self_key + "' -out '" + server_self +
                       "' -days 2 -sha256 -subj '/CN=localhost' "
                       "-addext 'subjectAltName=DNS:localhost' 2>/dev/null")) {
            return false;
        }

        /* Expired leaf: openssl x509 cannot set dates, openssl ca can. */
        const std::string cnf = dir + "/ca.cnf";
        if (!write_text(cnf, "[ca]\ndefault_ca = CA_default\n[CA_default]\n"
                             "dir = " + dir + "\n" +
                             "database = $dir/index.txt\nnew_certs_dir = $dir/newcerts\n"
                             "certificate = $dir/ca1.pem\nprivate_key = $dir/ca1.key\n"
                             "serial = $dir/serial\ndefault_md = sha256\n"
                             "policy = policy_any\ncopy_extensions = copy\n"
                             "[policy_any]\ncommonName = supplied\n")) {
            return false;
        }
        if (!write_text(dir + "/index.txt", "") || !write_text(dir + "/serial", "1000\n")) {
            return false;
        }
        return run_shell("openssl ca -batch -config '" + cnf + "' -in '" + dir +
                         "/server.csr' -out '" + server_expired +
                         "' -startdate 20200101000000Z -enddate 20200102000000Z -extfile '" +
                         ext + "' >/dev/null 2>&1");
    }
};

/* ------------------------------------------------------------ TLS cases --- */

struct TlsCaseIo {
    bool server_ctx_ok = false;
    bool client_ctx_ok = false;
    bool server_ok     = false;
    bool client_ok     = false;
    cyber::tls::TlsOutcome server_out;
    cyber::tls::TlsOutcome client_out;
    std::string echo;
    std::string client_peer_fp;
    std::string client_peer_subject;
    std::string server_peer_fp;
    std::string server_peer_subject;
};

void set_timeout(int fd) {
    struct timeval tv {};
    tv.tv_sec = 5;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

TlsCaseIo run_tls_case(const cyber::tls::TlsConfig& server_cfg,
                       const cyber::tls::TlsConfig& client_cfg,
                       const std::string& connect_host) {
    TlsCaseIo io;
    auto server_ctx = cyber::tls::TlsContext::server(server_cfg, io.server_out);
    io.server_ctx_ok = server_ctx.valid();
    auto client_ctx = cyber::tls::TlsContext::client(client_cfg, io.client_out);
    io.client_ctx_ok = client_ctx.valid();
    if (!io.server_ctx_ok || !io.client_ctx_ok) return io;

    const int lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return io;
    int one = 1;
    (void)::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in addr {};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port        = 0;
    if (::bind(lfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr) != 0 ||
        ::listen(lfd, 4) != 0) {
        ::close(lfd);
        return io;
    }
    socklen_t alen = sizeof addr;
    (void)::getsockname(lfd, reinterpret_cast<struct sockaddr*>(&addr), &alen);
    const uint16_t port = ntohs(addr.sin_port);

    std::thread server_thread([&] {
        const int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) return;
        set_timeout(cfd);
        cyber::tls::TlsOutcome out;
        auto connection = cyber::tls::TlsConnection::accept(server_ctx, cfd, out);
        io.server_out = out;
        if (!connection.valid()) {
            ::close(cfd);
            return;
        }
        io.server_ok = true;
        cyber::tls::TlsConnection::PeerIdentity identity;
        if (connection.peer_identity(identity).ok()) {
            io.server_peer_fp      = identity.sha256_fingerprint;
            io.server_peer_subject = identity.subject;
        }
        char buffer[256] = {};
        const long got = connection.read(buffer, sizeof buffer, out);
        if (got > 0) (void)connection.write(buffer, static_cast<size_t>(got), out);
        connection.shutdown();
        ::close(cfd);
    });

    const int cfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (cfd >= 0) {
        set_timeout(cfd);
        struct sockaddr_in peer {};
        peer.sin_family      = AF_INET;
        peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        peer.sin_port        = htons(port);
        if (::connect(cfd, reinterpret_cast<struct sockaddr*>(&peer), sizeof peer) == 0) {
            cyber::tls::TlsOutcome out;
            auto connection = cyber::tls::TlsConnection::connect(client_ctx, cfd, connect_host, out);
            io.client_out = out;
            if (connection.valid()) {
                io.client_ok = true;
                cyber::tls::TlsConnection::PeerIdentity identity;
                if (connection.peer_identity(identity).ok()) {
                    io.client_peer_fp      = identity.sha256_fingerprint;
                    io.client_peer_subject = identity.subject;
                }
                const std::string ping = "ping\n";
                if (connection.write(ping.data(), ping.size(), out)) {
                    char reply[256] = {};
                    const long got = connection.read(reply, sizeof reply, out);
                    if (got > 0) io.echo.assign(reply, static_cast<size_t>(got));
                }
                connection.shutdown();
            }
        }
        ::close(cfd);
    }
    server_thread.join();
    ::close(lfd);
    return io;
}

cyber::tls::TlsConfig server_config(const TestPki& pki, bool require_client_cert) {
    cyber::tls::TlsConfig cfg;
    cfg.cert_file           = pki.server;
    cfg.key_file            = pki.server_key;
    cfg.ca_file             = pki.ca1;
    cfg.require_client_cert = require_client_cert;
    return cfg;
}

cyber::tls::TlsConfig client_config(const std::string& ca, const std::string& cert = {},
                                   const std::string& key = {},
                                   const std::string& hostname = "localhost") {
    cyber::tls::TlsConfig cfg;
    cfg.ca_file   = ca;
    cfg.cert_file = cert;
    cfg.key_file  = key;
    cfg.hostname  = hostname;
    return cfg;
}

void tls_tests(const TestPki& pki) {
    using cyber::tls::TlsCode;
    {
        /* Positive: server authentication + application data round trip. */
        const auto io = run_tls_case(server_config(pki, false), client_config(pki.ca1),
                                    "localhost");
        CHECK(io.server_ctx_ok && io.client_ctx_ok);
        CHECK(io.server_ok && io.client_ok);
        CHECK_EQ(io.echo, std::string("ping\n"));
        CHECK_EQ(io.client_peer_fp, cert_sha256(pki.server));
        CHECK(io.client_peer_subject.find("CN=localhost") != std::string::npos);
    }
    {
        /* Positive mTLS: the server verifies the client certificate. */
        const auto io = run_tls_case(server_config(pki, true),
                                     client_config(pki.ca1, pki.client, pki.client_key),
                                     "localhost");
        CHECK(io.server_ok && io.client_ok);
        CHECK_EQ(io.server_peer_fp, cert_sha256(pki.client));
        CHECK(io.server_peer_subject.find("CN=subordinate-1") != std::string::npos);
    }
    {
        /* mTLS required, client presents nothing. */
        const auto io = run_tls_case(server_config(pki, true), client_config(pki.ca1),
                                     "localhost");
        CHECK(!io.server_ok);
        CHECK(io.server_out.code == TlsCode::ClientCertRequired);
        /* TLS 1.3 lets the client handshake complete before the server alert
         * lands; the cut is that no application byte is accepted. */
        CHECK(io.echo.empty());
    }
    {
        /* Client trusts CA2, server is CA1-signed: certificate rejected. */
        const auto io = run_tls_case(server_config(pki, false), client_config(pki.ca2),
                                     "localhost");
        CHECK(!io.client_ok);
        CHECK(io.client_out.code == TlsCode::CertificateRejected);
    }
    {
        /* Server trusts CA1, client cert is CA2-signed: mTLS refused. */
        const auto io = run_tls_case(
            server_config(pki, true),
            client_config(pki.ca1, pki.client_wrong_ca, pki.client_wrong_ca_key),
            "localhost");
        CHECK(!io.server_ok);
        CHECK(io.echo.empty());
    }
    {
        /* Expired server certificate: valid chain, past validity window. */
        cyber::tls::TlsConfig server = server_config(pki, false);
        server.cert_file             = pki.server_expired;
        const auto io = run_tls_case(server, client_config(pki.ca1), "localhost");
        CHECK(!io.client_ok);
        CHECK(io.client_out.code == TlsCode::CertificateRejected);
        CHECK(io.client_out.detail.find("expired") != std::string::npos);
    }
    {
        /* Hostname mismatch: the chain is valid, the name is not. */
        const auto io = run_tls_case(server_config(pki, false), client_config(pki.ca1),
                                     "not-the-server.example");
        CHECK(!io.client_ok);
        CHECK(io.client_out.code == TlsCode::HostnameRejected);
    }
    {
        /* Self-signed server certificate is not trusted by CA1. */
        cyber::tls::TlsConfig server = server_config(pki, false);
        server.cert_file             = pki.server_self;
        server.key_file              = pki.server_self_key;
        const auto io = run_tls_case(server, client_config(pki.ca1), "localhost");
        CHECK(!io.client_ok);
        CHECK(io.client_out.code == TlsCode::CertificateRejected);
    }
    {
        /* Tampered certificate material: refused before any socket exists. */
        const std::string tampered = pki.dir + "/server_tampered.pem";
        std::string text = read_text(pki.server);
        const size_t marker = text.find("-----BEGIN CERTIFICATE-----");
        if (marker != std::string::npos && text.size() > marker + 40) {
            text[marker + 35] = text[marker + 35] == 'A' ? 'B' : 'A';
        }
        CHECK(write_text(tampered, text));
        cyber::tls::TlsConfig server = server_config(pki, false);
        server.cert_file             = tampered;
        const auto io = run_tls_case(server, client_config(pki.ca1), "localhost");
        CHECK(!io.server_ctx_ok);
        CHECK(io.server_out.code == TlsCode::MaterialInvalid);
    }
    {
        /* Missing server material. */
        const auto io = run_tls_case(cyber::tls::TlsConfig{}, client_config(pki.ca1),
                                     "localhost");
        CHECK(!io.server_ctx_ok);
        CHECK(io.server_out.code == TlsCode::MaterialMissing);
    }
    {
        /* Key does not match the certificate. */
        cyber::tls::TlsConfig server = server_config(pki, false);
        server.key_file              = pki.client_key;
        const auto io = run_tls_case(server, client_config(pki.ca1), "localhost");
        CHECK(!io.server_ctx_ok);
        CHECK(io.server_out.code == TlsCode::MaterialInvalid);
        CHECK(io.server_out.detail.find("mismatch") != std::string::npos);
    }
    {
        /* Protocol floor: server TLS1.3 only, client capped at TLS1.2. */
        cyber::tls::TlsConfig server = server_config(pki, false);
        server.min_protocol_version = TLS1_3_VERSION;
        cyber::tls::TlsConfig client = client_config(pki.ca1);
        client.max_protocol_version = TLS1_2_VERSION;
        const auto io = run_tls_case(server, client, "localhost");
        CHECK(!io.client_ok);
        CHECK(!io.server_ok);
    }
    {
        /* A client without a hostname is refused at context creation: the
         * hostname check can never be skipped. */
        cyber::tls::TlsOutcome out;
        auto ctx = cyber::tls::TlsContext::client(client_config(pki.ca1, {}, {}, ""), out);
        CHECK(!ctx.valid());
        CHECK(out.code == TlsCode::MaterialInvalid);
        CHECK(out.detail.find("hostname-required") != std::string::npos);
    }
    {
        /* Cert without key (half a client identity) is refused. */
        cyber::tls::TlsOutcome out;
        auto ctx =
            cyber::tls::TlsContext::client(client_config(pki.ca1, pki.client, {}), out);
        CHECK(!ctx.valid());
        CHECK(out.code == TlsCode::MaterialInvalid);
    }
    {
        /* Unreadable CA path is typed, not silently "system store". */
        cyber::tls::TlsOutcome out;
        auto ctx = cyber::tls::TlsContext::client(
            client_config(pki.dir + "/does-not-exist.pem"), out);
        CHECK(!ctx.valid());
        CHECK(out.code == TlsCode::MaterialInvalid);
    }
}

/* -------------------------------------------------- federation authority --- */

cyber::mcp_federation::AuthorityProof make_proof(const std::string& session,
                                                 cyber::mcp_federation::Role role,
                                                 const std::string& authority,
                                                 uint64_t epoch, uint64_t nonce,
                                                 uint64_t now, uint64_t ttl,
                                                 const std::string& peer = {}) {
    cyber::mcp_federation::AuthorityProof p;
    p.session              = session;
    p.role                 = role;
    p.authority            = authority;
    p.epoch                = epoch;
    p.nonce                = nonce;
    p.issued_ns            = now;
    p.expires_ns           = now + ttl;
    p.peer_identity_sha256 = peer;
    p.envelope.canonical_payload = cyber::mcp_federation::canonical_authority_proof(p);
    auto signed_env = cyber::auth::sign_envelope(p.envelope.canonical_payload, epoch);
    if (signed_env) p.envelope = *signed_env;
    return p;
}

void federation_tests(const std::string& root) {
    using cyber::mcp_federation::AuthorityProof;
    using cyber::mcp_federation::FederationRegistry;
    using cyber::mcp_federation::ProofCode;
    using cyber::mcp_federation::ProofVerifier;
    using cyber::mcp_federation::Role;

    std::string key = "0123456789abcdef";
    for (int i = 0; i < 3; ++i) key += key;
    const std::string key_path = root + "/operator.key";
    CHECK(write_text(key_path, key, 0600));
    CHECK_EQ(::setenv("CYBER_OPERATOR_KEY_FILE", key_path.c_str(), 1), 0);

    const uint64_t now = 1'000'000'000ull;

    {
        ProofVerifier verifier("auth-1");
        auto p = make_proof("hns_1", Role::Authority, "auth-1", 1, 1, now, 1'000);
        CHECK(verifier.verify(p, now + 1, "hns_1", "").ok());
        /* Same proof again: replay, even inside the validity window. */
        CHECK(verifier.verify(p, now + 2, "hns_1", "").code == ProofCode::Replayed);
        auto p2 = make_proof("hns_1", Role::Authority, "auth-1", 2, 2, now, 1'000);
        CHECK(verifier.verify(p2, now + 3, "hns_1", "").ok());
        /* Older epoch with a fresh nonce: epoch rollback. */
        auto stale = make_proof("hns_1", Role::Authority, "auth-1", 1, 3, now, 1'000);
        CHECK(verifier.verify(stale, now + 4, "hns_1", "").code == ProofCode::EpochStale);
        /* Older nonce at a newer epoch: replay. */
        auto old_nonce = make_proof("hns_1", Role::Authority, "auth-1", 3, 2, now, 1'000);
        CHECK(verifier.verify(old_nonce, now + 5, "hns_1", "").code == ProofCode::Replayed);
    }
    {
        ProofVerifier verifier("auth-1");
        auto p = make_proof("hns_1", Role::Authority, "auth-1", 1, 1, now, 1'000);
        /* Tampered MAC. */
        auto bad_mac = p;
        bad_mac.envelope.hmac_sha256_hex.back() =
            bad_mac.envelope.hmac_sha256_hex.back() == '0' ? '1' : '0';
        CHECK(verifier.verify(bad_mac, now + 1, "hns_1", "").code ==
              ProofCode::SignatureInvalid);
        /* A structured field changed under the still-valid MAC. */
        auto bad_field = p;
        bad_field.issued_ns += 1;
        CHECK(verifier.verify(bad_field, now + 1, "hns_1", "").code ==
              ProofCode::PayloadMismatch);
        /* Expired / not yet valid. */
        auto expired = make_proof("hns_2", Role::Authority, "auth-1", 1, 1, now - 2'000, 1'000);
        CHECK(verifier.verify(expired, now, "hns_2", "").code == ProofCode::Expired);
        auto future = make_proof("hns_3", Role::Authority, "auth-1", 1, 1,
                                 now + 400'000'000'000ull, 1'000'000);
        CHECK(verifier.verify(future, now, "hns_3", "").code == ProofCode::NotYetValid);
        /* Wrong authority / session / role. */
        auto wrong_auth = make_proof("hns_1", Role::Authority, "auth-2", 1, 1, now, 1'000);
        CHECK(verifier.verify(wrong_auth, now + 1, "hns_1", "").code ==
              ProofCode::AuthorityMismatch);
        auto wrong_session = make_proof("hns_9", Role::Authority, "auth-1", 1, 1, now, 1'000);
        CHECK(verifier.verify(wrong_session, now + 1, "hns_1", "").code ==
              ProofCode::SessionMismatch);
        auto bad_role = make_proof("hns_1", Role::None, "auth-1", 1, 1, now, 1'000);
        CHECK(verifier.verify(bad_role, now + 1, "hns_1", "").code == ProofCode::RoleInvalid);
        /* Peer-identity binding (TLS fingerprint). The TLS cases above prove
         * the fingerprint really comes from the peer certificate; here it is
         * an opaque 64-hex identity. */
        const std::string peer(64, 'a');
        auto bound = make_proof("hns_1", Role::Authority, "auth-1", 1, 1, now, 1'000, peer);
        CHECK(verifier.verify(bound, now + 1, "hns_1", peer).ok());
        CHECK(verifier.verify(bound, now + 1, "hns_1", "deadbeef").code ==
              ProofCode::PeerIdentityMismatch);
        auto unbound = make_proof("hns_1", Role::Authority, "auth-1", 2, 2, now, 1'000);
        CHECK(verifier.verify(unbound, now + 1, "hns_1", peer, /*require_peer_binding=*/true)
                  .code == ProofCode::PeerIdentityMismatch);
    }
    {
        /* Missing operator key: NODATA, never a pass. */
        ProofVerifier verifier("auth-1");
        auto p = make_proof("hns_1", Role::Authority, "auth-1", 1, 1, now, 1'000);
        CHECK_EQ(::setenv("CYBER_OPERATOR_KEY_FILE", (root + "/absent.key").c_str(), 1), 0);
        CHECK(verifier.verify(p, now + 1, "hns_1", "").code == ProofCode::KeyUnavailable);
        CHECK_EQ(::setenv("CYBER_OPERATOR_KEY_FILE", key_path.c_str(), 1), 0);
    }
    {
        /* Registry: a valid proof declares; a duplicate authority or a
         * subordinate self-promotion is refused after a valid proof too. */
        FederationRegistry registry("auth-1");
        auto a1 = make_proof("hns_a", Role::Authority, "auth-1", 1, 1, now, 1'000);
        auto d1 = registry.declare_proven("hns_a", a1, now + 1, "");
        CHECK(d1.ok());
        CHECK(registry.role_of("hns_a") == Role::Authority);
        auto a2 = make_proof("hns_b", Role::Authority, "auth-1", 1, 1, now, 1'000);
        auto d2 = registry.declare_proven("hns_b", a2, now + 1, "");
        CHECK(!d2.ok());
        CHECK(d2.declaration.code ==
              cyber::mcp_federation::DeclarationCode::DuplicateAuthority);
        CHECK(registry.role_of("hns_b") == Role::None);
        auto s1 = make_proof("hns_c", Role::Subordinate, "auth-1", 1, 1, now, 1'000);
        CHECK(registry.declare_proven("hns_c", s1, now + 1, "").ok());
        auto promote = make_proof("hns_c", Role::Authority, "auth-1", 2, 2, now, 1'000);
        auto d3 = registry.declare_proven("hns_c", promote, now + 1, "");
        CHECK(!d3.ok());
        CHECK(d3.declaration.code == cyber::mcp_federation::DeclarationCode::SelfPromotion);
        CHECK(registry.role_of("hns_c") == Role::Subordinate);
        /* A failed proof mutates nothing. */
        auto bad = make_proof("hns_d", Role::Authority, "auth-1", 1, 1, now, 1'000);
        bad.envelope.hmac_sha256_hex.front() =
            bad.envelope.hmac_sha256_hex.front() == '0' ? '1' : '0';
        auto d4 = registry.declare_proven("hns_d", bad, now + 1, "");
        CHECK(!d4.ok());
        CHECK(d4.proof == ProofCode::SignatureInvalid);
        CHECK(registry.role_of("hns_d") == Role::None);
    }
    {
        /* Canonical framing: shifted field boundaries cannot collide. */
        AuthorityProof a;
        a.session   = "ab";
        a.role      = Role::Subordinate;
        a.authority = "c";
        a.epoch     = 1;
        a.nonce     = 2;
        a.issued_ns = 3;
        a.expires_ns = 4;
        AuthorityProof b = a;
        b.session   = "a";
        b.authority = "bc";
        CHECK(cyber::mcp_federation::canonical_authority_proof(a) !=
              cyber::mcp_federation::canonical_authority_proof(b));
    }
}

} // namespace

int main() {
    test_support::ScratchRoot scratch;
    const std::string root = scratch.path();
    std::printf("scratch=%s\n", root.c_str());

    TestPki pki;
    if (!pki.generate(root)) {
        std::fprintf(stderr, "NODATA:test-pki-generation-failed (openssl CLI required)\n");
        return 2;
    }
    std::printf("case tls\n");
    tls_tests(pki);
    std::printf("case federation_authority_proof\n");
    federation_tests(root);

    std::printf("%s: %d checks, %d failures\n", g_failures == 0 ? "PASS" : "FAIL", g_checks,
                g_failures);
    return g_failures == 0 ? 0 : 1;
}
