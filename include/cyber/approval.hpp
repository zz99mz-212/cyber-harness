#pragma once

/*
 * Wave 8 approval lifecycle.
 *
 * An approval request moves through a small, explicit state machine:
 *
 *   (none) --request--> pending --grant--> granted --consume--> consumed
 *                          |  \--deny-----> denied
 *                          \---expire-----> expired
 *
 * The store is SQLite-backed through the dynamic loader wrapper
 * (cyber/sqlite_dyn.hpp). Every transition is appended to an immutable ledger;
 * the approvals table only ever holds the current state.
 *
 * Exactly-once execution: consume() performs a single transaction whose
 * UPDATE carries a state CAS (`WHERE state='granted'`). A second consumer
 * therefore observes zero changed rows and is refused with
 * `NODATA:already-consumed:<consumer>`, never a silent success.
 *
 * Signed decisions: grant() and deny() require a non-empty signer and an
 * HMAC-SHA256 signature over a length-prefixed canonical message. The signing
 * key comes from set_signing_key() or the CYBER_APPROVAL_KEY environment
 * variable; an absent key is a refusal, not an empty-key MAC.
 */

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace cyber::control {

enum class ApprovalState { Pending, Granted, Denied, Expired, Consumed, Count };

struct ApprovalRequest {
    std::string id;
    std::string action;
    std::string target;
    std::string requester;
    std::string reason;
    std::string payload_sha;
    int         risk = 0;
    uint64_t    created_ns = 0;
    uint64_t    ttl_ns = 0;
};

struct ApprovalReceipt {
    std::string approval_id;
    std::string decision;
    std::string signer;
    std::string consumed_by;
    uint64_t    at_ns = 0;
    std::string sha256;
};

const char* approval_state_name(ApprovalState state) noexcept;
bool        parse_approval_state(std::string_view name, ApprovalState* out) noexcept;

/* Canonical content address of a request: action/target/requester/reason/risk.
 * id, created_ns and ttl_ns are excluded so an identical request dedupes. */
std::string approval_payload_sha(const ApprovalRequest& req);

/* Length-prefixed canonical messages covered by the HMAC. */
std::string approval_grant_message(std::string_view id, std::string_view signer);
std::string approval_deny_message(std::string_view id, std::string_view signer,
                                 std::string_view reason);

/* HMAC-SHA256 hex over `message`. */
std::string make_approval_signature(std::string_view key, std::string_view message);

class ApprovalStore {
public:
    static constexpr const char* kSigningKeyEnv = "CYBER_APPROVAL_KEY";

    ApprovalStore() = default;
    ~ApprovalStore();

    ApprovalStore(const ApprovalStore&)            = delete;
    ApprovalStore& operator=(const ApprovalStore&) = delete;

    /* Opens (creating if needed) the store and ensures the schema. */
    bool open(const std::string& path, std::string& err);
    void close() noexcept;
    bool is_open() const noexcept { return db_ != nullptr; }

    /* Overrides CYBER_APPROVAL_KEY for this store. */
    void set_signing_key(std::string key);

    /* Registers a request. Dedupes by payload_sha while a matching request is
     * pending, returning the existing id. Returns the approval id, or empty on
     * error. */
    std::string request(const ApprovalRequest& req, std::string& err);

    /* Signed state transitions pending -> granted. */
    bool grant(const std::string& id, const std::string& signer,
               const std::string& signature, std::string& err);

    /* Signed transition pending -> denied; fills a denial receipt. */
    bool deny(const std::string& id, const std::string& signer,
              const std::string& signature, const std::string& reason,
              ApprovalReceipt* out, std::string& err);

    /* Exactly-once transition granted -> consumed. A single transaction with a
     * state CAS decides the winner; a second consumer gets
     * NODATA:already-consumed:<consumer>. */
    bool consume(const std::string& id, const std::string& consumer,
                 ApprovalReceipt* out, std::string& err);

    /* pending -> expired. */
    bool expire(const std::string& id, std::string& err);

    /* Expires every pending request whose ttl has elapsed at now_ns. Returns the
     * number expired. ttl_ns == 0 means "no expiry". */
    std::size_t expire_due(uint64_t now_ns);

    std::vector<ApprovalRequest> pending() const;
    ApprovalReceipt              receipt(const std::string& id) const;

    /* Append-only ledger views. */
    std::size_t              ledger_entries() const;
    std::vector<std::string> ledger_for(const std::string& id) const;

private:
    bool        expire_locked(const std::string& id, uint64_t now_ns, std::string& err);
    std::string effective_key() const;

    sqlite3*            db_ = nullptr;
    std::string         signing_key_;
    mutable std::mutex  mu_;
};

} // namespace cyber::control
