#pragma once

/* ============================================================================
 * MCP transport/auth state helpers (Plan 23 §3/§8/§21.4).
 *
 * Pure, header-only validation shared by the server (cyber-mcp), the client
 * (mcp_client) and tests. Nothing here claims TLS is implemented: the helpers
 * only classify configuration so every caller can fail closed with a specific
 * typed NODATA reason instead of a generic refusal or a plaintext downgrade
 * (CW_A23_TLS_DOWNGRADE).
 * ========================================================================== */

#include <cctype>
#include <fstream>
#include <string>
#include <string_view>

namespace cyber::mcp_transport {

/* Empty string when the certificate/key material looks usable; otherwise a
 * typed reason token:
 *   tls-credentials-missing | tls-certificate-unreadable |
 *   tls-certificate-malformed | tls-key-unreadable | tls-key-malformed
 * "Looks usable" is not a TLS claim: the caller still refuses to serve TLS
 * until a verified stack is wired.
 */
inline std::string tls_material_state(const std::string& cert_path,
                                      const std::string& key_path) {
    if (cert_path.empty() || key_path.empty()) return "tls-credentials-missing";
    const auto read_bounded = [](const std::string& path, std::string& out) {
        std::ifstream in(path, std::ios::binary);
        if (!in) return false;
        char chunk[4096];
        while (in && out.size() < (1u << 20)) {
            in.read(chunk, sizeof chunk);
            out.append(chunk, static_cast<size_t>(in.gcount()));
        }
        return true;
    };
    std::string cert;
    if (!read_bounded(cert_path, cert)) return "tls-certificate-unreadable";
    if (cert.find("-----BEGIN CERTIFICATE-----") == std::string::npos) {
        return "tls-certificate-malformed";
    }
    std::string key;
    if (!read_bounded(key_path, key)) return "tls-key-unreadable";
    if (key.find("PRIVATE KEY-----") == std::string::npos) return "tls-key-malformed";
    return {};
}

/* CA bundle classification: empty path is "no custom CA" (system store), an
 * unreadable or non-PEM file is typed. */
inline std::string tls_ca_state(const std::string& ca_path) {
    if (ca_path.empty()) return {};
    std::ifstream in(ca_path, std::ios::binary);
    if (!in) return "tls-ca-unreadable";
    std::string data((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    if (data.find("-----BEGIN CERTIFICATE-----") == std::string::npos) {
        return "tls-ca-malformed";
    }
    return {};
}

/* A bearer credential is one printable token: no whitespace or control bytes
 * (they would split or smuggle HTTP headers). */
inline bool auth_token_syntactically_valid(std::string_view token) {
    if (token.empty()) return false;
    for (const char c : token) {
        if (std::isspace(static_cast<unsigned char>(c)) ||
            !std::isprint(static_cast<unsigned char>(c))) {
            return false;
        }
    }
    return true;
}

/* DNS-rebinding guard for the HTTP transport: a browser-originated request
 * must come from a loopback origin. An absent Origin (CLI, tests) is allowed.
 */
inline bool origin_allowed(std::string_view origin) {
    if (origin.empty()) return true;
    const size_t scheme = origin.find("://");
    if (scheme == std::string_view::npos) return false;
    std::string_view host = origin.substr(scheme + 3);
    const size_t slash = host.find('/');
    if (slash != std::string_view::npos) host = host.substr(0, slash);
    const size_t at = host.rfind('@');
    if (at != std::string_view::npos) host = host.substr(at + 1);
    if (!host.empty() && host.front() == '[') {
        const size_t close = host.find(']');
        if (close != std::string_view::npos) host = host.substr(0, close + 1);
    } else {
        const size_t colon = host.rfind(':');
        if (colon != std::string_view::npos) host = host.substr(0, colon);
    }
    return host == "127.0.0.1" || host == "localhost" || host == "[::1]" ||
           host == "::1";
}

} // namespace cyber::mcp_transport
