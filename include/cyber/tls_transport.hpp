#pragma once

/* ============================================================================
 * TLS / mTLS transport helpers (Plan 23 §5/§8/§18, REQ-A23-01,
 * CW_A23_TLS_DOWNGRADE).
 *
 * This header is the verified TLS stack the MCP server/client use. It is
 * backed by OpenSSL (the build already links -lssl -lcrypto) and it NEVER
 * weakens verification:
 *
 *   - Client contexts always set SSL_VERIFY_PEER against a CA the caller
 *     supplied (or the system trust store). A hostname is mandatory when
 *     hostname verification is on; there is no code path that sets
 *     SSL_VERIFY_NONE, no "accept self-signed" switch and no plaintext
 *     fallback. After the handshake the verify result is checked again.
 *   - Server contexts always verify a presented client certificate and, when
 *     mTLS is required, fail the handshake if none is presented
 *     (SSL_VERIFY_FAIL_IF_NO_PEER_CERT). The client CA list is advertised.
 *   - Peer identity is the SHA-256 of the DER peer certificate plus its
 *     RFC 2253 subject/issuer. Federation authority binding uses that
 *     fingerprint, never a caller-supplied name.
 *
 * Every refusal is typed (NODATA:<reason> / RED:<reason>); none is an empty
 * success. Header-only so the server, the client and tests share exactly one
 * implementation without a new translation unit.
 * ========================================================================== */

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>

namespace cyber::tls {

enum class TlsCode : std::uint8_t {
    Ok = 0,
    MaterialMissing,
    MaterialInvalid,
    ContextFailed,
    HandshakeFailed,
    CertificateRejected,
    HostnameRejected,
    ClientCertRequired,
    PeerIdentityUnavailable,
    IoFailed,
    ProtocolRejected,
};

inline const char* tls_token(TlsCode code) noexcept {
    switch (code) {
        case TlsCode::Ok:                   return "OK:tls-verified";
        case TlsCode::MaterialMissing:      return "NODATA:tls-credentials-missing";
        case TlsCode::MaterialInvalid:      return "NODATA:tls-material-invalid";
        case TlsCode::ContextFailed:        return "NODATA:tls-context-failed";
        case TlsCode::HandshakeFailed:      return "RED:tls-handshake-failed";
        case TlsCode::CertificateRejected:  return "RED:tls-certificate-rejected";
        case TlsCode::HostnameRejected:     return "RED:tls-hostname-mismatch";
        case TlsCode::ClientCertRequired:   return "RED:tls-client-cert-required";
        case TlsCode::PeerIdentityUnavailable:
            return "NODATA:peer-identity-unavailable";
        case TlsCode::IoFailed:             return "RED:tls-io-failed";
        case TlsCode::ProtocolRejected:     return "RED:tls-protocol-rejected";
    }
    return "NODATA:tls-unknown";
}

/* Typed outcome. `detail` is an OpenSSL reason string or a short stable
 * token; it never carries key material or a private path. */
struct TlsOutcome {
    TlsCode     code = TlsCode::Ok;
    std::string detail;

    bool ok() const noexcept { return code == TlsCode::Ok; }
    std::string token() const {
        std::string out = tls_token(code);
        if (!detail.empty()) out += ":" + detail;
        return out;
    }
};

inline TlsOutcome fail(TlsCode code, std::string detail = {}) {
    return TlsOutcome{code, std::move(detail)};
}

/* Drains and clears the OpenSSL error queue into a bounded reason string. */
inline std::string openssl_reason() {
    std::string out;
    for (int i = 0; i < 4; ++i) {
        const unsigned long e = ERR_get_error();
        if (e == 0) break;
        char buf[256];
        ERR_error_string_n(e, buf, sizeof buf);
        if (!out.empty()) out += ";";
        out += buf;
    }
    ERR_clear_error();
    return out;
}

inline std::string verify_error_string(long verify_result) {
    if (verify_result == X509_V_OK) return {};
    const char* text = X509_verify_cert_error_string(verify_result);
    return text != nullptr ? std::string(text) : "verify-failed";
}

/* Backend identification for receipts (never a claim of FIPS etc.). */
inline std::string backend_version() {
    return std::string("openssl:") + OpenSSL_version(OPENSSL_VERSION);
}

struct TlsConfig {
    /* Server: leaf certificate chain (PEM). Client: optional client cert. */
    std::string cert_file;
    std::string key_file;
    /* Trust anchor bundle (PEM). Empty means the system trust store. */
    std::string ca_file;
    /* Client only: expected server name (SNI + X509 host check). */
    std::string hostname;
    /* Server only: require a client certificate (mTLS). */
    bool require_client_cert = true;
    /* Client only: never skip the hostname check. */
    bool verify_hostname = true;
    /* Floor is TLS 1.2 unless a caller raises it; there is no "any". */
    long min_protocol_version = TLS1_2_VERSION;
    /* 0 keeps the library maximum. */
    long max_protocol_version = 0;
    /* Bounded chain depth. */
    int  verify_depth = 5;
};

/* Owns one SSL_CTX. Move-only; the destructor frees it. */
class TlsContext {
public:
    TlsContext() = default;
    TlsContext(const TlsContext&)            = delete;
    TlsContext& operator=(const TlsContext&) = delete;
    TlsContext(TlsContext&& other) noexcept : ctx_(other.ctx_) { other.ctx_ = nullptr; }
    TlsContext& operator=(TlsContext&& other) noexcept {
        if (this != &other) {
            if (ctx_ != nullptr) SSL_CTX_free(ctx_);
            ctx_       = other.ctx_;
            other.ctx_ = nullptr;
        }
        return *this;
    }
    ~TlsContext() {
        if (ctx_ != nullptr) SSL_CTX_free(ctx_);
    }

    bool valid() const noexcept { return ctx_ != nullptr; }
    SSL_CTX* raw() const noexcept { return ctx_; }

    /* Server context. Loads the chain and key, checks they match, and
     * configures client-certificate verification. */
    static TlsContext server(const TlsConfig& config, TlsOutcome& outcome) {
        TlsContext self;
        if (config.cert_file.empty() || config.key_file.empty()) {
            outcome = fail(TlsCode::MaterialMissing);
            return self;
        }
        SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
        self.ctx_   = ctx;
        if (ctx == nullptr) {
            outcome = fail(TlsCode::ContextFailed, openssl_reason());
            return self;
        }
        apply_common(ctx, config);
        if (SSL_CTX_use_certificate_chain_file(ctx, config.cert_file.c_str()) != 1) {
            outcome = fail(TlsCode::MaterialInvalid, "certificate:" + openssl_reason());
            return TlsContext{};
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, config.key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
            outcome = fail(TlsCode::MaterialInvalid, "private-key:" + openssl_reason());
            return TlsContext{};
        }
        if (SSL_CTX_check_private_key(ctx) != 1) {
            outcome = fail(TlsCode::MaterialInvalid, "key-cert-mismatch");
            return TlsContext{};
        }
        if (config.ca_file.empty()) {
            if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
                outcome = fail(TlsCode::MaterialInvalid, "system-ca-unavailable");
                return TlsContext{};
            }
        } else if (SSL_CTX_load_verify_locations(ctx, config.ca_file.c_str(), nullptr) != 1) {
            outcome = fail(TlsCode::MaterialInvalid, "ca:" + openssl_reason());
            return TlsContext{};
        }
        if (!config.ca_file.empty()) {
            if (STACK_OF(X509_NAME)* names = SSL_load_client_CA_file(config.ca_file.c_str());
                names != nullptr) {
                SSL_CTX_set_client_CA_list(ctx, names);
            }
        }
        /* Always verify a presented client certificate; mTLS additionally
         * refuses a connection that presents none. */
        int mode = SSL_VERIFY_PEER;
        if (config.require_client_cert) mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        /* The call site keeps SSL_VERIFY_PEER literal so a static
         * cut-wire can prove verification is never disabled. */
        SSL_CTX_set_verify(ctx, mode | SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_verify_depth(ctx, config.verify_depth);
        outcome = TlsOutcome{};
        return self;
    }

    /* Client context. Client certificates are optional but must be a pair. */
    static TlsContext client(const TlsConfig& config, TlsOutcome& outcome) {
        TlsContext self;
        if (config.verify_hostname && config.hostname.empty()) {
            /* Fail closed: an unnamed peer cannot be authenticated. */
            outcome = fail(TlsCode::MaterialInvalid, "hostname-required");
            return self;
        }
        if (config.cert_file.empty() != config.key_file.empty()) {
            outcome = fail(TlsCode::MaterialInvalid, "client-cert-key-pair-incomplete");
            return self;
        }
        SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
        self.ctx_   = ctx;
        if (ctx == nullptr) {
            outcome = fail(TlsCode::ContextFailed, openssl_reason());
            return self;
        }
        apply_common(ctx, config);
        if (config.ca_file.empty()) {
            if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
                outcome = fail(TlsCode::MaterialInvalid, "system-ca-unavailable");
                return TlsContext{};
            }
        } else if (SSL_CTX_load_verify_locations(ctx, config.ca_file.c_str(), nullptr) != 1) {
            outcome = fail(TlsCode::MaterialInvalid, "ca:" + openssl_reason());
            return TlsContext{};
        }
        if (!config.cert_file.empty()) {
            if (SSL_CTX_use_certificate_chain_file(ctx, config.cert_file.c_str()) != 1) {
                outcome = fail(TlsCode::MaterialInvalid, "client-certificate:" + openssl_reason());
                return TlsContext{};
            }
            if (SSL_CTX_use_PrivateKey_file(ctx, config.key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
                outcome = fail(TlsCode::MaterialInvalid, "client-key:" + openssl_reason());
                return TlsContext{};
            }
            if (SSL_CTX_check_private_key(ctx) != 1) {
                outcome = fail(TlsCode::MaterialInvalid, "client-key-cert-mismatch");
                return TlsContext{};
            }
        }
        /* Always verify; there is no anonymous or opportunistic mode. */
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_verify_depth(ctx, config.verify_depth);
        outcome = TlsOutcome{};
        return self;
    }

private:
    static void apply_common(SSL_CTX* ctx, const TlsConfig& config) {
        (void)SSL_CTX_set_min_proto_version(ctx, config.min_protocol_version);
        if (config.max_protocol_version != 0) {
            (void)SSL_CTX_set_max_proto_version(ctx, config.max_protocol_version);
        }
        (void)SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION |
                                            SSL_OP_CIPHER_SERVER_PREFERENCE |
                                            SSL_OP_NO_TICKET);
        SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY);
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    }

    SSL_CTX* ctx_ = nullptr;
};

/* One established (or in-progress) TLS connection over an owned-by-caller fd.
 * The connection never closes the fd; the caller does.
 */
class TlsConnection {
public:
    TlsConnection() = default;
    TlsConnection(const TlsConnection&)            = delete;
    TlsConnection& operator=(const TlsConnection&) = delete;
    TlsConnection(TlsConnection&& other) noexcept : ssl_(other.ssl_) {
        other.ssl_ = nullptr;
    }
    TlsConnection& operator=(TlsConnection&& other) noexcept {
        if (this != &other) {
            if (ssl_ != nullptr) SSL_free(ssl_);
            ssl_       = other.ssl_;
            other.ssl_ = nullptr;
        }
        return *this;
    }
    ~TlsConnection() {
        if (ssl_ != nullptr) SSL_free(ssl_);
    }

    bool valid() const noexcept { return ssl_ != nullptr; }
    SSL* raw() const noexcept { return ssl_; }

    /* Server-side handshake on an accepted fd. */
    static TlsConnection accept(TlsContext& ctx, int fd, TlsOutcome& outcome) {
        TlsConnection self;
        if (!ctx.valid() || fd < 0) {
            outcome = fail(TlsCode::ContextFailed);
            return self;
        }
        SSL* ssl = SSL_new(ctx.raw());
        self.ssl_ = ssl;
        if (ssl == nullptr) {
            outcome = fail(TlsCode::ContextFailed, openssl_reason());
            return self;
        }
        if (SSL_set_fd(ssl, fd) != 1) {
            outcome = fail(TlsCode::ContextFailed, openssl_reason());
            return TlsConnection{};
        }
        SSL_set_accept_state(ssl);
        ERR_clear_error();
        const int rc = SSL_accept(ssl);
        if (rc != 1) {
            outcome = handshake_failure(ssl, rc);
            return TlsConnection{};
        }
        return finish_handshake(std::move(self), outcome, /*require_peer_cert=*/false);
    }

    /* Client-side handshake on a connected fd. The hostname is both SNI and
     * the RFC 6125 host check; it cannot be skipped. */
    static TlsConnection connect(TlsContext& ctx, int fd, const std::string& hostname,
                                 TlsOutcome& outcome) {
        TlsConnection self;
        if (!ctx.valid() || fd < 0) {
            outcome = fail(TlsCode::ContextFailed);
            return self;
        }
        if (hostname.empty()) {
            outcome = fail(TlsCode::MaterialInvalid, "hostname-required");
            return self;
        }
        SSL* ssl = SSL_new(ctx.raw());
        self.ssl_ = ssl;
        if (ssl == nullptr) {
            outcome = fail(TlsCode::ContextFailed, openssl_reason());
            return self;
        }
        if (SSL_set_fd(ssl, fd) != 1) {
            outcome = fail(TlsCode::ContextFailed, openssl_reason());
            return TlsConnection{};
        }
        if (SSL_set_tlsext_host_name(ssl, hostname.c_str()) != 1) {
            outcome = fail(TlsCode::ContextFailed, "sni:" + openssl_reason());
            return TlsConnection{};
        }
        if (SSL_set1_host(ssl, hostname.c_str()) != 1) {
            outcome = fail(TlsCode::ContextFailed, "host-check:" + openssl_reason());
            return TlsConnection{};
        }
        SSL_set_connect_state(ssl);
        ERR_clear_error();
        const int rc = SSL_connect(ssl);
        if (rc != 1) {
            outcome = handshake_failure(ssl, rc);
            return TlsConnection{};
        }
        return finish_handshake(std::move(self), outcome, /*require_peer_cert=*/true);
    }

    /* Bounded read. >0 bytes, 0 clean close, -1 typed failure (outcome set). */
    long read(void* buffer, std::size_t length, TlsOutcome& outcome) {
        if (ssl_ == nullptr) {
            outcome = fail(TlsCode::IoFailed, "no-connection");
            return -1;
        }
        std::size_t got = 0;
        ERR_clear_error();
        const int rc = SSL_read_ex(ssl_, buffer, length, &got);
        if (rc == 1) return static_cast<long>(got);
        const int err = SSL_get_error(ssl_, rc);
        if (err == SSL_ERROR_ZERO_RETURN) return 0;
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            outcome = fail(TlsCode::IoFailed, "want-retry");
            return -1;
        }
        if (err == SSL_ERROR_SYSCALL && got == 0) return 0;
        outcome = fail(TlsCode::IoFailed, openssl_reason());
        return -1;
    }

    /* Bounded write: the whole buffer or a typed failure. */
    bool write(const void* buffer, std::size_t length, TlsOutcome& outcome) {
        if (ssl_ == nullptr) {
            outcome = fail(TlsCode::IoFailed, "no-connection");
            return false;
        }
        std::size_t offset = 0;
        while (offset < length) {
            std::size_t wrote = 0;
            ERR_clear_error();
            const int rc = SSL_write_ex(ssl_, static_cast<const char*>(buffer) + offset,
                                        length - offset, &wrote);
            if (rc != 1) {
                const int err = SSL_get_error(ssl_, rc);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) continue;
                outcome = fail(TlsCode::IoFailed, openssl_reason());
                return false;
            }
            offset += wrote;
        }
        return true;
    }

    /* One-directional close_notify; the fd stays with the caller. */
    void shutdown() {
        if (ssl_ != nullptr) {
            (void)SSL_shutdown(ssl_);
            ERR_clear_error();
        }
    }

    struct PeerIdentity {
        std::string subject;
        std::string issuer;
        std::string sha256_fingerprint;
        bool        verified = false;
    };

    /* Identity of the verified peer certificate. */
    TlsOutcome peer_identity(PeerIdentity& out) const {
        if (ssl_ == nullptr) return fail(TlsCode::PeerIdentityUnavailable, "no-connection");
        X509* cert = SSL_get1_peer_certificate(ssl_);
        if (cert == nullptr) return fail(TlsCode::PeerIdentityUnavailable, "no-peer-certificate");
        out.subject = name_of(X509_get_subject_name(cert));
        out.issuer  = name_of(X509_get_issuer_name(cert));
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int  digest_len = 0;
        if (X509_digest(cert, EVP_sha256(), digest, &digest_len) != 1) {
            X509_free(cert);
            return fail(TlsCode::PeerIdentityUnavailable, "digest-failed");
        }
        static const char* hex = "0123456789abcdef";
        out.sha256_fingerprint.clear();
        for (unsigned int i = 0; i < digest_len; ++i) {
            out.sha256_fingerprint.push_back(hex[(digest[i] >> 4) & 0xf]);
            out.sha256_fingerprint.push_back(hex[digest[i] & 0xf]);
        }
        out.verified = SSL_get_verify_result(ssl_) == X509_V_OK;
        X509_free(cert);
        return TlsOutcome{};
    }

    long verify_result() const {
        return ssl_ != nullptr ? SSL_get_verify_result(ssl_) : X509_V_ERR_UNSPECIFIED;
    }

private:
    static std::string name_of(X509_NAME* name) {
        if (name == nullptr) return {};
        BIO* bio = BIO_new(BIO_s_mem());
        if (bio == nullptr) return {};
        std::string out;
        if (X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253) >= 0) {
            char* data = nullptr;
            const long n = BIO_get_mem_data(bio, &data);
            if (data != nullptr && n > 0) out.assign(data, static_cast<std::size_t>(n));
        }
        BIO_free(bio);
        return out;
    }

    static TlsOutcome handshake_failure(SSL* ssl, int rc) {
        const int  err    = SSL_get_error(ssl, rc);
        const long verify = SSL_get_verify_result(ssl);
        const std::string reason = openssl_reason();
        if (verify != X509_V_OK) {
            const std::string detail = verify_error_string(verify);
            if (detail.find("ostname mismatch") != std::string::npos ||
                detail.find("P address mismatch") != std::string::npos) {
                return fail(TlsCode::HostnameRejected, detail);
            }
            return fail(TlsCode::CertificateRejected, detail);
        }
        if (reason.find("no suitable certificate") != std::string::npos ||
            reason.find("certificate required") != std::string::npos ||
            reason.find("did not return a certificate") != std::string::npos) {
            return fail(TlsCode::ClientCertRequired, "client-certificate-required");
        }
        if (reason.find("protocol version") != std::string::npos) {
            return fail(TlsCode::ProtocolRejected, "protocol-version");
        }
        if (err == SSL_ERROR_SYSCALL && reason.empty()) {
            return fail(TlsCode::HandshakeFailed, "peer-closed");
        }
        return fail(TlsCode::HandshakeFailed, reason.empty() ? "handshake-failed" : reason);
    }

    /* Defense in depth: a handshake that "succeeded" with a non-OK verify
     * result is refused instead of trusted. */
    static TlsConnection finish_handshake(TlsConnection connection, TlsOutcome& outcome,
                                          bool require_peer_cert) {
        const long verify = SSL_get_verify_result(connection.ssl_);
        if (verify != X509_V_OK) {
            outcome = fail(TlsCode::CertificateRejected, verify_error_string(verify));
            return TlsConnection{};
        }
        if (require_peer_cert) {
            X509* cert = SSL_get1_peer_certificate(connection.ssl_);
            if (cert == nullptr) {
                outcome = fail(TlsCode::PeerIdentityUnavailable, "no-peer-certificate");
                return TlsConnection{};
            }
            X509_free(cert);
        }
        outcome = TlsOutcome{};
        return connection;
    }

    SSL* ssl_ = nullptr;
};

} // namespace cyber::tls
