#pragma once

/* ============================================================================
 * MCP federation registry (Plan 23 §2/§5/§21.3, INV-A23-1).
 *
 * One authority per federation. This header is the transport-independent
 * bookkeeping both sides of a bridge use:
 *
 *   - FederationRegistry (authority side): records each hns_* session's
 *     declared role (authority / subordinate), rejects a second authority for
 *     the same authority id, rejects subordinate self-promotion, and admits
 *     capability leases with a monotonic per-session epoch. A lease epoch is
 *     single use: replaying an older request (same or lower epoch) is a typed
 *     refusal, not a second execution. cut() revokes every lease up to the
 *     last admitted epoch, which is what a terminated bridge or an operator
 *     revocation does.
 *
 *   - EpochGuard (subordinate side): the mirror. A subordinate accepts an
 *     authority epoch only if it is strictly newer than the last one seen, so
 *     a replayed initialize/lease response from an older authority state is
 *     refused (two-sided cut-wire: each side independently rejects stale
 *     state).
 *
 * Everything is typed: a refusal carries a stable token
 * (NODATA:<reason> / RED:<reason>), never an empty success. This header is
 * header-only on purpose: it is shared by the server, the client and tests
 * without adding a translation unit to the build.
 * ========================================================================== */

#include "cyber/auth_sign.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::mcp_federation {

/* ------------------------------------------------------------- roles --- */

enum class Role : std::uint8_t { None = 0, Authority, Subordinate };

inline const char* role_name(Role role) noexcept {
    switch (role) {
        case Role::Authority:   return "authority";
        case Role::Subordinate: return "subordinate";
        case Role::None:        break;
    }
    return "none";
}

/* Parses the wire spelling. Unknown/empty is Role::None with `ok=false` for a
 * non-empty unknown token (the caller distinguishes absent from malformed). */
inline Role parse_role(std::string_view text, bool* ok = nullptr) noexcept {
    bool good = true;
    Role role = Role::None;
    if (text == "authority") {
        role = Role::Authority;
    } else if (text == "subordinate") {
        role = Role::Subordinate;
    } else if (!text.empty() && text != "none" && text != "observer") {
        good = false;
    }
    if (ok != nullptr) *ok = good;
    return role;
}

/* ----------------------------------------------------- declaration --- */

enum class DeclarationCode : std::uint8_t {
    Ok = 0,
    SessionInvalid,
    AuthorityUnknown,
    DuplicateAuthority,
    SelfPromotion,
    RoleLocked,
};

inline const char* declaration_token(DeclarationCode code) noexcept {
    switch (code) {
        case DeclarationCode::Ok:                 return "OK:federation-role";
        case DeclarationCode::SessionInvalid:     return "NODATA:federation-session-invalid";
        case DeclarationCode::AuthorityUnknown:   return "NODATA:authority-unknown";
        case DeclarationCode::DuplicateAuthority: return "RED:duplicate-authority";
        case DeclarationCode::SelfPromotion:      return "RED:subordinate-self-promotion";
        case DeclarationCode::RoleLocked:         return "NODATA:authority-declaration-locked";
    }
    return "NODATA:federation-role";
}

struct Declaration {
    DeclarationCode code  = DeclarationCode::Ok;
    Role            role  = Role::None;
    std::uint64_t   epoch = 0;

    bool ok() const noexcept { return code == DeclarationCode::Ok; }
};

/* ------------------------------------------------------------ lease --- */

enum class LeaseCode : std::uint8_t {
    Ok = 0,
    NoLease,
    Malformed,
    Expired,
    Replayed,
    EpochStale,
    SubjectMismatch,
    AuthorityMismatch,
    Revoked,
    SubordinateDenied,
    NotDeclared,
};

inline const char* lease_token(LeaseCode code) noexcept {
    switch (code) {
        case LeaseCode::Ok:                return "OK:lease";
        case LeaseCode::NoLease:           return "NODATA:lease-required";
        case LeaseCode::Malformed:         return "NODATA:lease-invalid";
        case LeaseCode::Expired:           return "NODATA:lease-expired";
        case LeaseCode::Replayed:          return "RED:lease-replayed";
        case LeaseCode::EpochStale:        return "RED:lease-epoch-stale";
        case LeaseCode::SubjectMismatch:   return "RED:lease-subject-mismatch";
        case LeaseCode::AuthorityMismatch: return "RED:lease-authority-mismatch";
        case LeaseCode::Revoked:           return "RED:lease-revoked";
        case LeaseCode::SubordinateDenied: return "RED:subordinate-cannot-mutate";
        case LeaseCode::NotDeclared:       return "NODATA:authority-undeclared";
    }
    return "NODATA:lease-invalid";
}

/* A capability lease as carried in tools/call params._meta.lease.
 *   id       bounded opaque token; identifies one lease lineage
 *   epoch    monotonic per session; every admission must strictly increase it
 *   expires  absolute ns deadline (0 is malformed, not "never")
 *   subject  optional hns_* the lease was issued to (must match the caller)
 *   authority optional authority id the lease was issued by
 */
struct Lease {
    std::string   id;
    std::string   subject;
    std::string   authority;
    std::string   mutation_class;
    std::uint64_t epoch      = 0;
    std::uint64_t expires_ns = 0;
};

struct LeaseDecision {
    LeaseCode     code  = LeaseCode::NoLease;
    std::uint64_t epoch = 0;

    bool ok() const noexcept { return code == LeaseCode::Ok; }
};

inline constexpr std::size_t kMaxLeaseIdBytes = 128;

/* ------------------------------------------------- authority proof --- */

/* A role declaration is only trustworthy when it is signed and bound to the
 * session, the authority id, a monotonic epoch, a single-use nonce, a validity
 * window and (on network transports) the verified TLS peer identity. The
 * envelope is the existing U22 HMAC-SHA256 SignedEnvelope; this layer adds no
 * new primitive. Fields are covered by the signature through
 * canonical_authority_proof(), and verification reconstructs that payload
 * from the structured fields so a field cannot be swapped under a valid MAC.
 */
struct AuthorityProof {
    std::string   session;
    Role          role = Role::None;
    std::string   authority;
    std::uint64_t epoch      = 0;
    std::uint64_t nonce      = 0;
    std::uint64_t issued_ns  = 0;
    std::uint64_t expires_ns = 0;
    /* SHA-256 of the peer certificate (TLS/mTLS); empty for stdio. */
    std::string   peer_identity_sha256;
    auth::SignedEnvelope envelope;
};

namespace detail {
inline void append_framed(std::string& out, std::string_view key, std::string_view value) {
    out += key;
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out += value;
    out += '\n';
}
} // namespace detail

/* Canonical signed payload. Every variable-length field is length-prefixed so
 * a shifted boundary cannot collide; fixed-width numbers are decimal. */
inline std::string canonical_authority_proof(const AuthorityProof& proof) {
    std::string out = "cyber.federation.authority-proof.v1\n";
    detail::append_framed(out, "session", proof.session);
    detail::append_framed(out, "role", role_name(proof.role));
    detail::append_framed(out, "authority", proof.authority);
    detail::append_framed(out, "epoch", std::to_string(proof.epoch));
    detail::append_framed(out, "nonce", std::to_string(proof.nonce));
    detail::append_framed(out, "issued_ns", std::to_string(proof.issued_ns));
    detail::append_framed(out, "expires_ns", std::to_string(proof.expires_ns));
    detail::append_framed(out, "peer_identity_sha256", proof.peer_identity_sha256);
    return out;
}

enum class ProofCode : std::uint8_t {
    Ok = 0,
    Malformed,
    SignatureInvalid,
    PayloadMismatch,
    KeyUnavailable,
    AuthorityMismatch,
    SessionMismatch,
    RoleInvalid,
    Expired,
    NotYetValid,
    Replayed,
    EpochStale,
    PeerIdentityMismatch,
};

inline const char* proof_token(ProofCode code) noexcept {
    switch (code) {
        case ProofCode::Ok:                  return "OK:authority-proof";
        case ProofCode::Malformed:           return "NODATA:authority-proof-malformed";
        case ProofCode::SignatureInvalid:    return "RED:authority-proof-signature-invalid";
        case ProofCode::PayloadMismatch:      return "RED:authority-proof-field-mismatch";
        case ProofCode::KeyUnavailable:      return "NODATA:operator-key-absent";
        case ProofCode::AuthorityMismatch:   return "RED:authority-proof-authority-mismatch";
        case ProofCode::SessionMismatch:     return "RED:authority-proof-session-mismatch";
        case ProofCode::RoleInvalid:         return "RED:authority-proof-role-invalid";
        case ProofCode::Expired:             return "RED:authority-proof-expired";
        case ProofCode::NotYetValid:         return "RED:authority-proof-not-yet-valid";
        case ProofCode::Replayed:            return "RED:authority-proof-replayed";
        case ProofCode::EpochStale:          return "RED:authority-proof-epoch-stale";
        case ProofCode::PeerIdentityMismatch:
            return "RED:authority-proof-peer-mismatch";
    }
    return "NODATA:authority-proof-malformed";
}

/* Authority proofs travel between processes (and potentially hosts), so
 * their validity window is wall-clock time. The harness's cyber::core::now_ns()
 * is a monotonic uptime clock: correct for in-process ordering, wrong for a
 * signed cross-process deadline. */
inline std::uint64_t wall_now_ns() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

struct ProofDecision {
    ProofCode     code  = ProofCode::Malformed;
    std::uint64_t epoch = 0;

    bool ok() const noexcept { return code == ProofCode::Ok; }
};

/* Stateful verifier: remembers the highest accepted (epoch, nonce) per
 * session so a replayed proof is refused even inside its validity window.
 * State is updated only on success, so a failed attempt cannot burn a nonce.
 */
class ProofVerifier {
public:
    explicit ProofVerifier(std::string authority_id = {},
                           std::uint64_t max_clock_skew_ns = 300ull * 1000ull * 1000ull * 1000ull)
        : authority_id_(std::move(authority_id)), max_clock_skew_ns_(max_clock_skew_ns) {}

    const std::string& authority_id() const noexcept { return authority_id_; }

    ProofDecision verify(const AuthorityProof& proof, std::uint64_t now_ns,
                         std::string_view session, std::string_view peer_identity_sha256,
                         bool require_peer_binding = false) {
        if (session.empty() || proof.session.empty() || proof.authority.empty() ||
            proof.epoch == 0 || proof.nonce == 0 || proof.expires_ns <= proof.issued_ns ||
            proof.envelope.canonical_payload.empty() ||
            proof.envelope.hmac_sha256_hex.empty()) {
            return {ProofCode::Malformed, 0};
        }
        if (proof.role != Role::Authority && proof.role != Role::Subordinate) {
            return {ProofCode::RoleInvalid, 0};
        }
        if (proof.session != session) {
            return {ProofCode::SessionMismatch, 0};
        }
        if (!authority_id_.empty() && proof.authority != authority_id_) {
            return {ProofCode::AuthorityMismatch, 0};
        }
        if (proof.expires_ns <= now_ns) {
            return {ProofCode::Expired, 0};
        }
        if (proof.issued_ns > now_ns + max_clock_skew_ns_) {
            return {ProofCode::NotYetValid, 0};
        }
        if (require_peer_binding || !proof.peer_identity_sha256.empty()) {
            if (peer_identity_sha256.empty() ||
                proof.peer_identity_sha256 != peer_identity_sha256) {
                return {ProofCode::PeerIdentityMismatch, 0};
            }
        }

        std::string detail;
        switch (auth::verify_envelope(proof.envelope, &detail)) {
            case auth::VerifyOutcome::Verified:
                break;
            case auth::VerifyOutcome::KeyUnavailable:
                return {ProofCode::KeyUnavailable, 0};
            case auth::VerifyOutcome::Tampered:
                return {ProofCode::SignatureInvalid, 0};
            case auth::VerifyOutcome::MalformedEnvelope:
            default:
                return {ProofCode::Malformed, 0};
        }
        /* The MAC covers envelope.canonical_payload; bind the structured
         * fields to it so no field can be changed under a valid MAC. */
        if (canonical_authority_proof(proof) != proof.envelope.canonical_payload) {
            return {ProofCode::PayloadMismatch, 0};
        }

        const auto it = seen_.find(proof.session);
        if (it != seen_.end()) {
            if (proof.nonce <= it->second.nonce) return {ProofCode::Replayed, it->second.epoch};
            if (proof.epoch < it->second.epoch) return {ProofCode::EpochStale, it->second.epoch};
        }
        Seen& seen = seen_[proof.session];
        if (proof.nonce > seen.nonce) seen.nonce = proof.nonce;
        if (proof.epoch > seen.epoch) seen.epoch = proof.epoch;
        return {ProofCode::Ok, proof.epoch};
    }

    std::uint64_t last_epoch(const std::string& session) const {
        const auto it = seen_.find(session);
        return it == seen_.end() ? 0 : it->second.epoch;
    }

    void forget(const std::string& session) { seen_.erase(session); }

private:
    struct Seen {
        std::uint64_t nonce = 0;
        std::uint64_t epoch = 0;
    };

    std::string                    authority_id_;
    std::uint64_t                  max_clock_skew_ns_;
    std::map<std::string, Seen>     seen_;
};



/* ----------------------------------------------------------- registry --- */

class FederationRegistry {
public:
    explicit FederationRegistry(std::string authority_id = {})
        : authority_id_(std::move(authority_id)), proof_verifier_(authority_id_) {}

    const std::string& authority_id() const noexcept { return authority_id_; }
    std::uint64_t      global_epoch() const noexcept { return global_epoch_; }

    /* Declares (or re-declares idempotently) one session's role.
     *   - Authority requires the server's own authority id (or any non-empty
     *     id when the server has none) and is unique among live sessions.
     *   - Subordinate may name the authority; it can never later become
     *     Authority without a new signed operator path (not modelled here, so
     *     the change is refused typed).
     *   - Role::None records an observer and is always allowed.
     */
    Declaration declare(const std::string& session, Role role,
                        const std::string& authority) {
        if (session.empty()) return {DeclarationCode::SessionInvalid, Role::None, 0};

        auto it = sessions_.find(session);
        if (it != sessions_.end()) {
            const SessionState& s = it->second;
            if (s.role == role && s.authority == authority) {
                return {DeclarationCode::Ok, s.role, s.epoch};
            }
            if (s.role == Role::Subordinate && role == Role::Authority) {
                return {DeclarationCode::SelfPromotion, s.role, s.epoch};
            }
            if (s.role != Role::None) {
                return {DeclarationCode::RoleLocked, s.role, s.epoch};
            }
        }

        if (role == Role::Authority) {
            if (authority.empty()) {
                return {DeclarationCode::AuthorityUnknown, Role::None, 0};
            }
            if (!authority_id_.empty() && authority != authority_id_) {
                return {DeclarationCode::AuthorityUnknown, Role::None, 0};
            }
            for (const auto& [other, state] : sessions_) {
                if (other == session) continue;
                if (state.active && state.role == Role::Authority &&
                    state.authority == authority) {
                    return {DeclarationCode::DuplicateAuthority, Role::None, 0};
                }
            }
        } else if (role == Role::Subordinate) {
            if (!authority_id_.empty() && authority != authority_id_) {
                return {DeclarationCode::AuthorityUnknown, Role::None, 0};
            }
        }

        SessionState& state = sessions_[session];
        state.role           = role;
        state.authority      = authority;
        state.active         = true;
        state.epoch          = ++global_epoch_;
        return {DeclarationCode::Ok, role, state.epoch};
    }

    struct ProvenDeclaration {
        Declaration declaration;
        ProofCode   proof = ProofCode::Ok;

        bool ok() const noexcept {
            return proof == ProofCode::Ok && declaration.ok();
        }
    };

    /* Verifies a signed authority proof and, only when it is valid, applies
     * the declaration. A failed proof performs no registry mutation.
     */
    ProvenDeclaration declare_proven(const std::string& session,
                                     const AuthorityProof& proof,
                                     std::uint64_t now_ns,
                                     std::string_view peer_identity_sha256,
                                     bool require_peer_binding = false) {
        const ProofDecision decision = proof_verifier_.verify(
            proof, now_ns, session, peer_identity_sha256, require_peer_binding);
        if (!decision.ok()) {
            return {Declaration{}, decision.code};
        }
        return {declare(session, proof.role, proof.authority), ProofCode::Ok};
    }

    ProofVerifier& proof_verifier() noexcept { return proof_verifier_; }
    const ProofVerifier& proof_verifier() const noexcept { return proof_verifier_; }

    /* Admits one lease for one mutation. The epoch must strictly exceed every
     * previously admitted epoch for the session; replaying any older request
     * is refused even if its expiry is still in the future.
     */
    LeaseDecision admit_lease(const std::string& session, const Lease& lease,
                              std::uint64_t now_ns) {
        auto it = sessions_.find(session);
        if (it == sessions_.end() || it->second.role == Role::None) {
            return {LeaseCode::NotDeclared, 0};
        }
        SessionState& s = it->second;
        if (s.role == Role::Subordinate) return {LeaseCode::SubordinateDenied, s.lease_epoch};

        if (lease.expires_ns != 0 && lease.expires_ns <= now_ns) {
            return {LeaseCode::Expired, s.lease_epoch};
        }
        if (lease.id.empty() || lease.id.size() > kMaxLeaseIdBytes ||
            lease.epoch == 0 || lease.expires_ns == 0) {
            return {LeaseCode::Malformed, s.lease_epoch};
        }
        if (!lease.subject.empty() && lease.subject != session) {
            return {LeaseCode::SubjectMismatch, s.lease_epoch};
        }
        if (!lease.authority.empty() && !authority_id_.empty() &&
            lease.authority != authority_id_) {
            return {LeaseCode::AuthorityMismatch, s.lease_epoch};
        }
        if (lease.epoch <= s.revoked_through) {
            return {LeaseCode::Revoked, s.lease_epoch};
        }
        if (lease.epoch <= s.lease_epoch) {
            return {lease.id == s.lease_id ? LeaseCode::Replayed : LeaseCode::EpochStale,
                    s.lease_epoch};
        }
        s.lease_epoch = lease.epoch;
        s.lease_id    = lease.id;
        return {LeaseCode::Ok, s.lease_epoch};
    }

    /* Revokes every lease up to the last admitted epoch. Returns false when
     * the session is unknown. The role survives: a cut bridge can still read.
     */
    bool cut(const std::string& session) {
        auto it = sessions_.find(session);
        if (it == sessions_.end()) return false;
        SessionState& s = it->second;
        s.revoked_through =
            s.revoked_through > s.lease_epoch ? s.revoked_through : s.lease_epoch;
        s.lease_id.clear();
        ++global_epoch_;
        return true;
    }

    /* Forgets a session entirely (connection closed / peer released). */
    bool release(const std::string& session) {
        return sessions_.erase(session) != 0;
    }

    Role role_of(const std::string& session) const {
        const auto it = sessions_.find(session);
        return it == sessions_.end() ? Role::None : it->second.role;
    }
    bool is_authority(const std::string& session) const {
        return role_of(session) == Role::Authority;
    }
    bool is_subordinate(const std::string& session) const {
        return role_of(session) == Role::Subordinate;
    }
    std::uint64_t lease_epoch_of(const std::string& session) const {
        const auto it = sessions_.find(session);
        return it == sessions_.end() ? 0 : it->second.lease_epoch;
    }
    std::uint64_t revoked_through(const std::string& session) const {
        const auto it = sessions_.find(session);
        return it == sessions_.end() ? 0 : it->second.revoked_through;
    }
    std::size_t session_count() const noexcept { return sessions_.size(); }

    /* Deterministic snapshot (sessions sorted by id) for receipts/tests. */
    std::string snapshot_json() const {
        std::string out = "{\"authority_id\":" + quote(authority_id_) +
                          ",\"global_epoch\":" + std::to_string(global_epoch_) +
                          ",\"sessions\":[";
        bool first = true;
        for (const auto& [id, s] : sessions_) {
            if (!first) out += ",";
            first = false;
            out += "{\"session\":" + quote(id) + ",\"role\":" + quote(role_name(s.role)) +
                   ",\"authority\":" + quote(s.authority) +
                   ",\"epoch\":" + std::to_string(s.epoch) +
                   ",\"lease_epoch\":" + std::to_string(s.lease_epoch) +
                   ",\"lease_id\":" + quote(s.lease_id) +
                   ",\"revoked_through\":" + std::to_string(s.revoked_through) +
                   ",\"active\":" + (s.active ? "true" : "false") + "}";
        }
        out += "]}";
        return out;
    }

private:
    struct SessionState {
        Role          role            = Role::None;
        std::string   authority;
        std::uint64_t epoch           = 0;
        std::uint64_t lease_epoch     = 0;
        std::string   lease_id;
        std::uint64_t revoked_through = 0;
        bool          active          = true;
    };

    static std::string quote(std::string_view text) {
        std::string out = "\"";
        for (const char c : text) {
            switch (c) {
                case '"':  out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (static_cast<unsigned char>(c) < 0x20) {
                        static const char* hex = "0123456789abcdef";
                        out += "\\u00";
                        out.push_back(hex[(static_cast<unsigned char>(c) >> 4) & 0xf]);
                        out.push_back(hex[static_cast<unsigned char>(c) & 0xf]);
                    } else {
                        out.push_back(c);
                    }
            }
        }
        out.push_back('"');
        return out;
    }

    std::string                       authority_id_;
    std::map<std::string, SessionState> sessions_;
    std::uint64_t                     global_epoch_ = 0;
    ProofVerifier                     proof_verifier_;
};

/* ------------------------------------------------- subordinate epoch --- */

/* The client-side half of the cut-wire: an authority epoch is accepted only
 * once and only forward. Replaying a response captured before a cut is
 * refused because its epoch is not strictly newer.
 */
class EpochGuard {
public:
    bool accept(std::uint64_t epoch) {
        if (epoch == 0 || epoch <= last_) return false;
        last_ = epoch;
        return true;
    }
    std::uint64_t last() const noexcept { return last_; }
    void reset() noexcept { last_ = 0; }

private:
    std::uint64_t last_ = 0;
};

} // namespace cyber::mcp_federation
