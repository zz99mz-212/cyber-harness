/*
 * Plan 02 §9-§11 - admission frontier, capability singleton algebra and
 * exactly-once effect claims. See include/cyber/admission.hpp for the contract.
 *
 * Implementation notes:
 *   - The frontier uses ordered containers only. Its digest is therefore a
 *     function of the admitted set, not of hash-table iteration order.
 *   - admit() is all-or-nothing: every reject returns before the first
 *     mutation and the caller can compare admission_frontier_digest() before
 *     and after to prove it.
 *   - The journal is ordinary SQLite in WAL mode through the project's
 *     dynamic loader wrapper (no link-time sqlite3-dev dependency). Each
 *     frontier save is one transaction, so a crash leaves the previous
 *     complete frontier rather than a half-written one.
 */

#include "cyber/admission.hpp"

#include "cyber/auth_sign.hpp"
#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>
#include <mutex>
#include <sstream>

namespace cyber::admission {

namespace {

bool is_hex64(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

uint64_t wall_ns() noexcept {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count());
}

/* Length-prefixed canonical field encoding: key=<len>:<bytes>; . Independent
 * of locale and of any container iteration order (keys are emitted in a fixed
 * order by each caller). */
void append_field(std::string& out, std::string_view key, std::string_view value) {
    out += key;
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
    out += ';';
}

void append_u64(std::string& out, std::string_view key, uint64_t value) {
    append_field(out, key, std::to_string(value));
}

std::string sha256_hex(std::string_view data) {
    return cyber::core::sha256_hex(data);
}

/* ======================= sqlite helpers (dynamic API) ==================== */

using cyber::sqlite::Api;

struct Stmt final {
    sqlite3_stmt* s = nullptr;

    Stmt() = default;
    explicit Stmt(sqlite3_stmt* stmt) : s(stmt) {}
    ~Stmt() {
        if (s) Api::get().finalize(s);
    }
    Stmt(const Stmt&)            = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& other) noexcept : s(other.s) { other.s = nullptr; }
    Stmt& operator=(Stmt&& other) noexcept {
        if (this != &other) {
            if (s) Api::get().finalize(s);
            s       = other.s;
            other.s = nullptr;
        }
        return *this;
    }
    sqlite3_stmt* get() const noexcept { return s; }
};

bool exec_sql(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = Api::get();
    char*       msg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        err = msg ? std::string(msg)
                  : (db ? std::string(api.errmsg(db)) : std::string("sqlite exec failed"));
        if (msg) api.free(msg);
        return false;
    }
    if (msg) api.free(msg);
    return true;
}

bool prepare(sqlite3* db, const char* sql, Stmt& out, std::string& err) {
    const auto&   api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        err = db ? std::string(api.errmsg(db)) : std::string("sqlite prepare failed");
        if (raw) api.finalize(raw);
        return false;
    }
    out = Stmt(raw);
    return true;
}

void bind_text(sqlite3_stmt* stmt, int index, std::string_view value) {
    Api::get().bind_text(stmt, index, value.data(), static_cast<int>(value.size()),
                         CYBER_SQLITE_TRANSIENT);
}

std::string column_text(sqlite3_stmt* stmt, int column) {
    const auto&          api = Api::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (!txt) return {};
    const int n = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
}

bool step_done(sqlite3_stmt* stmt, std::string& err) {
    const int rc = Api::get().step(stmt);
    if (rc != SQLITE_DONE) {
        err = std::string("sqlite step rc=") + std::to_string(rc);
        return false;
    }
    return true;
}

void rollback_quiet(sqlite3* db) {
    const auto& api = Api::get();
    char*       msg = nullptr;
    api.exec(db, "ROLLBACK;", nullptr, nullptr, &msg);
    if (msg) api.free(msg);
}

constexpr const char* kJournalSchema =
    "PRAGMA journal_mode=WAL;"
    "PRAGMA synchronous=FULL;"
    "CREATE TABLE IF NOT EXISTS admission_seen("
    " issuer_id TEXT NOT NULL,"
    " issuer_seq INTEGER NOT NULL,"
    " target_tick INTEGER NOT NULL,"
    " PRIMARY KEY(issuer_id, issuer_seq));"
    "CREATE TABLE IF NOT EXISTS admission_max_seq("
    " issuer_id TEXT PRIMARY KEY,"
    " max_seq INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS admission_meta("
    " key TEXT PRIMARY KEY,"
    " value TEXT NOT NULL);"
    "CREATE TABLE IF NOT EXISTS admission_effects("
    " session_id TEXT NOT NULL,"
    " tool_use_id TEXT NOT NULL,"
    " slot INTEGER NOT NULL,"
    " claim_sha256 TEXT NOT NULL,"
    " claimed_ns INTEGER NOT NULL,"
    " PRIMARY KEY(session_id, tool_use_id, slot));"
    "CREATE TABLE IF NOT EXISTS admission_receipts("
    " seq INTEGER PRIMARY KEY,"
    " record_sha256 TEXT NOT NULL UNIQUE CHECK(length(record_sha256)=64),"
    " prior_record_sha256 TEXT NOT NULL,"
    " authority_sha256 TEXT NOT NULL CHECK(length(authority_sha256)=64),"
    " receipt_sha256 TEXT NOT NULL CHECK(length(receipt_sha256)=64),"
    " session_id TEXT NOT NULL,"
    " issuer_id TEXT NOT NULL,"
    " issuer_seq INTEGER NOT NULL,"
    " target_tick INTEGER NOT NULL,"
    " kind INTEGER NOT NULL,"
    " reject INTEGER NOT NULL,"
    " detail TEXT NOT NULL,"
    " payload_sha256 TEXT NOT NULL,"
    " frontier_before TEXT NOT NULL,"
    " frontier_after TEXT NOT NULL,"
    " ticket_sha256 TEXT NOT NULL,"
    " key_id TEXT NOT NULL,"
    " hw_fingerprint TEXT NOT NULL,"
    " lamport_seq INTEGER NOT NULL,"
    " hmac_sha256 TEXT NOT NULL,"
    " recorded_ns INTEGER NOT NULL);";

} // namespace

/* ===========================================================================
 * 1. Order key
 * ========================================================================= */

const char* command_kind_name(CommandKind kind) noexcept {
    switch (kind) {
        case CommandKind::PhaseTransition: return "phase_transition";
        case CommandKind::ActuatorWrite:   return "actuator_write";
        case CommandKind::LeaseMint:       return "lease_mint";
        case CommandKind::StopAuthority:   return "stop_authority";
        case CommandKind::Seal:            return "seal";
        case CommandKind::Replay:          return "replay";
        case CommandKind::Count:           break;
    }
    return "unknown";
}

int compare_order_key(const OrderKey& a, const OrderKey& b) noexcept {
    if (a.target_tick != b.target_tick) return a.target_tick < b.target_tick ? -1 : 1;
    const int issuer = a.issuer_id.compare(b.issuer_id);
    if (issuer != 0) return issuer < 0 ? -1 : 1;
    if (a.issuer_seq != b.issuer_seq) return a.issuer_seq < b.issuer_seq ? -1 : 1;
    if (a.kind != b.kind) return a.kind < b.kind ? -1 : 1;
    return 0;
}

bool operator<(const OrderKey& a, const OrderKey& b) noexcept {
    return compare_order_key(a, b) < 0;
}

bool operator==(const OrderKey& a, const OrderKey& b) noexcept {
    return compare_order_key(a, b) == 0;
}

std::string order_key_canonical(const OrderKey& key) {
    std::string out;
    append_u64(out, "tick", key.target_tick);
    append_field(out, "issuer", key.issuer_id);
    append_u64(out, "seq", key.issuer_seq);
    append_u64(out, "kind", key.kind);
    return out;
}

const char* admission_reject_name(AdmissionReject reject) noexcept {
    switch (reject) {
        case AdmissionReject::None:            return "none";
        case AdmissionReject::Duplicate:       return "duplicate";
        case AdmissionReject::Stale:           return "stale";
        case AdmissionReject::Unauthorized:    return "unauthorized";
        case AdmissionReject::TopologyInvalid: return "topology-invalid";
        case AdmissionReject::CooldownInvalid: return "cooldown-invalid";
        case AdmissionReject::Malformed:       return "malformed";
        case AdmissionReject::FrontierFull:    return "frontier-full";
    }
    return "unknown";
}

bool reject_is_requeueable(AdmissionReject reject) noexcept {
    switch (reject) {
        case AdmissionReject::None:
        case AdmissionReject::Duplicate:
            return false; /* already fired: never retry */
        case AdmissionReject::Stale:
        case AdmissionReject::Unauthorized:
        case AdmissionReject::TopologyInvalid:
        case AdmissionReject::CooldownInvalid:
        case AdmissionReject::Malformed:
        case AdmissionReject::FrontierFull:
            return true; /* frontier untouched: repair and retry */
    }
    return false;
}

bool operator<(const SeenEntry& a, const SeenEntry& b) noexcept {
    if (a.issuer_id != b.issuer_id) return a.issuer_id < b.issuer_id;
    return a.issuer_seq < b.issuer_seq;
}

std::string admission_frontier_digest(const AdmissionHeads& heads) {
    std::string out;
    append_u64(out, "current_tick", heads.current_tick);
    append_u64(out, "topology_epoch", heads.topology_epoch);
    append_u64(out, "seen_limit", heads.seen_limit);
    append_u64(out, "next_auto_seq", heads.next_auto_seq);
    /* Authorization policy is configuration, not frontier state: it is not
     * persisted by the journal and therefore not part of the digest. */
    append_u64(out, "seen", heads.seen.size());
    for (const SeenEntry& entry : heads.seen) {
        append_field(out, "seen_issuer", entry.issuer_id);
        append_u64(out, "seen_seq", entry.issuer_seq);
        append_u64(out, "seen_tick", entry.target_tick);
    }
    append_u64(out, "max_seq", heads.max_seq.size());
    for (const auto& [issuer, seq] : heads.max_seq) {
        append_field(out, "max_issuer", issuer);
        append_u64(out, "max_seq", seq);
    }
    return sha256_hex(out);
}

std::string admission_authority_digest(const AdmissionHeads& heads,
                                       std::string_view ruleset_id) {
    std::string out;
    append_field(out, "ruleset", ruleset_id);
    append_u64(out, "topology_epoch", heads.topology_epoch);
    append_u64(out, "authorized", heads.authorized_issuers.size());
    for (const std::string& issuer : heads.authorized_issuers) {
        append_field(out, "authorized_issuer", issuer);
    }
    append_u64(out, "quarantined", heads.quarantined_issuers.size());
    for (const std::string& issuer : heads.quarantined_issuers) {
        append_field(out, "quarantined_issuer", issuer);
    }
    return sha256_hex(out);
}

/* ===========================================================================
 * 2. The admission boundary
 * ========================================================================= */

namespace {

AdmitResult reject(const OrderKey& order, AdmissionReject code, std::string detail) {
    AdmitResult r;
    r.admitted = false;
    r.reject   = code;
    r.detail   = std::move(detail);
    r.order    = order;
    return r;
}

/* A request is well formed when every bounded field is inside its bound and
 * the required identity fields are present. An out-of-bound request is
 * refused, never truncated. */
bool request_well_formed(const AdmissionRequest& req, std::string& why) {
    if (req.issuer_id.empty()) {
        why = "empty-issuer";
        return false;
    }
    if (req.issuer_id.size() > kMaxIssuerIdBytes) {
        why = "issuer-too-long";
        return false;
    }
    if (req.session_id.size() > kMaxSessionIdBytes) {
        why = "session-too-long";
        return false;
    }
    if (req.payload.size() > kMaxPayloadBytes) {
        why = "payload-too-large";
        return false;
    }
    if (req.ruleset_id.size() > kMaxRulesetIdBytes) {
        why = "ruleset-too-long";
        return false;
    }
    if (req.content_id.size() > kMaxContentIdBytes) {
        why = "content-id-too-long";
        return false;
    }
    if (req.kind >= static_cast<uint8_t>(CommandKind::Count)) {
        why = "unknown-kind";
        return false;
    }
    return true;
}

std::string ticket_sha256(const OrderKey& order, const std::string& ruleset_id,
                          const std::string& content_id) {
    std::string material;
    append_field(material, "order", order_key_canonical(order));
    append_field(material, "ruleset", ruleset_id);
    append_field(material, "content", content_id);
    return sha256_hex(material);
}

} // namespace

AdmitResult admit(AdmissionHeads& heads, const AdmissionRequest& request) {
    OrderKey order;
    order.target_tick = request.target_tick;
    order.issuer_id   = request.issuer_id;
    order.issuer_seq  = request.issuer_seq;
    order.kind        = request.kind;

    std::string why;
    if (!request_well_formed(request, why)) {
        return reject(order, AdmissionReject::Malformed, why);
    }

    /* Fixed conjunction, first failure wins. Nothing is mutated before the
     * final return of an admit. */
    const SeenEntry probe{request.issuer_id, request.issuer_seq, 0};
    if (heads.seen.find(probe) != heads.seen.end()) {
        return reject(order, AdmissionReject::Duplicate, "duplicate");
    }
    const auto max_it = heads.max_seq.find(request.issuer_id);
    if (max_it != heads.max_seq.end() && request.issuer_seq <= max_it->second) {
        return reject(order, AdmissionReject::Stale, "stale-seq");
    }
    if (request.target_tick < heads.current_tick) {
        return reject(order, AdmissionReject::Stale, "stale-tick");
    }
    /* Unknown (not allowlisted) and Quarantined (revoked even if allowlisted)
     * are both refused before the frontier can move. */
    if (heads.quarantined_issuers.find(request.issuer_id) !=
        heads.quarantined_issuers.end()) {
        return reject(order, AdmissionReject::Unauthorized, "issuer-quarantined");
    }
    if (heads.authorized_issuers.find(request.issuer_id) == heads.authorized_issuers.end()) {
        return reject(order, AdmissionReject::Unauthorized, "issuer-not-authorized");
    }
    if (request.topology_epoch != heads.topology_epoch) {
        return reject(order, AdmissionReject::TopologyInvalid,
                      "epoch-" + std::to_string(request.topology_epoch) + "-expected-" +
                          std::to_string(heads.topology_epoch));
    }
    if (request.cooldown_deadline_ns != 0 && heads.now_ns < request.cooldown_deadline_ns) {
        return reject(order, AdmissionReject::CooldownInvalid, "cooldown-active");
    }

    if (heads.seen.size() >= heads.seen_limit) {
        (void)enforce_seen_bound(heads);
        if (heads.seen.size() >= heads.seen_limit) {
            return reject(order, AdmissionReject::FrontierFull, "seen-limit");
        }
    }

    /* Full pass: the insert, the max_seq bump and the tick move are the same
     * atomic step from the caller's point of view. */
    heads.seen.insert(SeenEntry{request.issuer_id, request.issuer_seq, request.target_tick});
    auto [it, inserted] = heads.max_seq.emplace(request.issuer_id, request.issuer_seq);
    if (!inserted && request.issuer_seq > it->second) it->second = request.issuer_seq;
    if (request.target_tick > heads.current_tick) heads.current_tick = request.target_tick;

    AdmitResult r;
    r.admitted         = true;
    r.reject           = AdmissionReject::None;
    r.detail           = "admitted";
    r.order            = order;
    r.ticket.order     = order;
    r.ticket.issuer_id = request.issuer_id;
    r.ticket.issuer_seq = request.issuer_seq;
    r.ticket.ticket_sha256 = ticket_sha256(order, request.ruleset_id, request.content_id);
    return r;
}

void sort_admission_requests(std::vector<AdmissionRequest>& requests) {
    std::stable_sort(requests.begin(), requests.end(),
                     [](const AdmissionRequest& a, const AdmissionRequest& b) {
                         const OrderKey ka{a.target_tick, a.issuer_id, a.issuer_seq, a.kind};
                         const OrderKey kb{b.target_tick, b.issuer_id, b.issuer_seq, b.kind};
                         return ka < kb;
                     });
}

std::vector<AdmitResult> admit_batch(AdmissionHeads& heads,
                                    const std::vector<AdmissionRequest>& requests) {
    std::vector<AdmissionRequest> sorted = requests;
    sort_admission_requests(sorted);
    std::vector<AdmitResult> results;
    results.reserve(sorted.size());
    for (const AdmissionRequest& req : sorted) {
        results.push_back(admit(heads, req));
    }
    return results;
}

size_t compact_frontier(AdmissionHeads& heads, uint64_t watermark) {
    size_t dropped = 0;
    for (auto it = heads.seen.begin(); it != heads.seen.end();) {
        if (it->target_tick <= watermark) {
            it = heads.seen.erase(it);
            ++dropped;
        } else {
            ++it;
        }
    }
    return dropped;
}

size_t enforce_seen_bound(AdmissionHeads& heads) {
    if (heads.seen.size() < heads.seen_limit) return 0;
    constexpr uint64_t kKeepWindowTicks = 1024;
    const uint64_t watermark =
        heads.current_tick > kKeepWindowTicks ? heads.current_tick - kKeepWindowTicks : 0;
    size_t dropped = compact_frontier(heads, watermark);
    if (heads.seen.size() < heads.seen_limit) return dropped;

    /* Watermark compaction could not free enough: evict oldest ticks. The
     * max_seq map is retained, so an evicted command replays as Stale
     * (fail-closed), never as admitted. */
    std::vector<SeenEntry> entries(heads.seen.begin(), heads.seen.end());
    std::sort(entries.begin(), entries.end(),
              [](const SeenEntry& a, const SeenEntry& b) {
                  if (a.target_tick != b.target_tick) return a.target_tick < b.target_tick;
                  return a < b;
              });
    const size_t excess = heads.seen.size() - heads.seen_limit + 1;
    for (size_t i = 0; i < excess && i < entries.size(); ++i) {
        heads.seen.erase(entries[i]);
        ++dropped;
    }
    return dropped;
}

/* ===========================================================================
 * 3. Durable journal
 * ========================================================================= */

struct AdmissionJournal::Impl {
    std::string      path;
    sqlite3*         db = nullptr;
    bool             initialized = false;
    mutable std::mutex mu;
};

namespace {

/* Writes the complete frontier into the current transaction. Never commits or
 * rolls back: the caller owns the transaction boundary so a frontier and its
 * receipt record can commit together. */
bool write_frontier_rows(sqlite3* db, const AdmissionHeads& heads, std::string& err) {
    if (!exec_sql(db, "DELETE FROM admission_seen;", err)) return false;
    if (!exec_sql(db, "DELETE FROM admission_max_seq;", err)) return false;
    if (!exec_sql(db, "DELETE FROM admission_meta;", err)) return false;

    Stmt insert_seen;
    if (!prepare(db, "INSERT INTO admission_seen(issuer_id,issuer_seq,target_tick)"
                     " VALUES(?1,?2,?3);", insert_seen, err)) {
        return false;
    }
    for (const SeenEntry& e : heads.seen) {
        const auto& api = Api::get();
        api.reset(insert_seen.get());
        bind_text(insert_seen.get(), 1, e.issuer_id);
        api.bind_int64(insert_seen.get(), 2, static_cast<int64_t>(e.issuer_seq));
        api.bind_int64(insert_seen.get(), 3, static_cast<int64_t>(e.target_tick));
        if (!step_done(insert_seen.get(), err)) return false;
    }

    Stmt insert_max;
    if (!prepare(db, "INSERT INTO admission_max_seq(issuer_id,max_seq) VALUES(?1,?2);",
                 insert_max, err)) {
        return false;
    }
    for (const auto& [issuer, seq] : heads.max_seq) {
        const auto& api = Api::get();
        api.reset(insert_max.get());
        bind_text(insert_max.get(), 1, issuer);
        api.bind_int64(insert_max.get(), 2, static_cast<int64_t>(seq));
        if (!step_done(insert_max.get(), err)) return false;
    }

    Stmt insert_meta;
    if (!prepare(db, "INSERT INTO admission_meta(key,value) VALUES(?1,?2);", insert_meta,
                 err)) {
        return false;
    }
    const std::pair<const char*, std::string> meta[] = {
        {"current_tick", std::to_string(heads.current_tick)},
        {"topology_epoch", std::to_string(heads.topology_epoch)},
        {"seen_limit", std::to_string(heads.seen_limit)},
        {"next_auto_seq", std::to_string(heads.next_auto_seq)},
    };
    for (const auto& [key, value] : meta) {
        const auto& api = Api::get();
        api.reset(insert_meta.get());
        bind_text(insert_meta.get(), 1, key);
        bind_text(insert_meta.get(), 2, value);
        if (!step_done(insert_meta.get(), err)) return false;
    }
    return true;
}

/* Appends one receipt record inside the current transaction. The caller owns
 * the transaction so a frontier write and its receipt commit atomically. */
bool append_receipt_row(sqlite3* db, const AdmissionReceipt& receipt,
                        std::string_view authority_sha256, bool sign_record,
                        AdmissionReceiptRecord* out, std::string& err) {
    if (!is_hex64(authority_sha256)) {
        err = "RED:authority-digest-malformed";
        return false;
    }
    if (!receipt.verify()) {
        err = "RED:receipt-unsealed";
        return false;
    }
    AdmissionReceiptRecord record;
    record.authority_sha256 = std::string(authority_sha256);
    record.receipt          = receipt;

    Stmt head;
    if (!prepare(db, "SELECT seq,record_sha256 FROM admission_receipts"
                     " ORDER BY seq DESC LIMIT 1;", head, err)) {
        return false;
    }
    const auto& api = Api::get();
    const int   rc  = api.step(head.get());
    if (rc == SQLITE_ROW) {
        record.seq                 = static_cast<uint64_t>(api.column_int64(head.get(), 0)) + 1;
        record.prior_record_sha256 = column_text(head.get(), 1);
    } else if (rc == SQLITE_DONE) {
        record.seq                 = 1;
        record.prior_record_sha256.clear();
    } else {
        err = "receipt-head-unreadable";
        return false;
    }

    if (sign_record) {
        auto envelope = cyber::auth::sign_envelope(record.payload(), record.seq);
        if (envelope) {
            record.key_id          = envelope->key_id;
            record.hw_fingerprint  = envelope->hw_fingerprint;
            record.lamport_seq     = envelope->lamport_seq;
            record.hmac_sha256_hex = envelope->hmac_sha256_hex;
        }
        /* Key absence is typed NODATA, not an error: the record is still
         * persisted hash-bound, and verification reports the signature
         * disposition separately. */
    }
    record.record_sha256 = record.compute_sha256();

    Stmt insert;
    if (!prepare(db,
                 "INSERT INTO admission_receipts("
                 " seq,record_sha256,prior_record_sha256,authority_sha256,receipt_sha256,"
                 " session_id,issuer_id,issuer_seq,target_tick,kind,reject,detail,"
                 " payload_sha256,frontier_before,frontier_after,ticket_sha256,"
                 " key_id,hw_fingerprint,lamport_seq,hmac_sha256,recorded_ns)"
                 " VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,"
                 " ?17,?18,?19,?20,?21);",
                 insert, err)) {
        return false;
    }
    api.bind_int64(insert.get(), 1, static_cast<int64_t>(record.seq));
    bind_text(insert.get(), 2, record.record_sha256);
    bind_text(insert.get(), 3, record.prior_record_sha256);
    bind_text(insert.get(), 4, record.authority_sha256);
    bind_text(insert.get(), 5, receipt.receipt_sha256);
    bind_text(insert.get(), 6, receipt.session_id);
    bind_text(insert.get(), 7, receipt.issuer_id);
    api.bind_int64(insert.get(), 8, static_cast<int64_t>(receipt.issuer_seq));
    api.bind_int64(insert.get(), 9, static_cast<int64_t>(receipt.target_tick));
    api.bind_int64(insert.get(), 10, static_cast<int64_t>(receipt.kind));
    api.bind_int64(insert.get(), 11, static_cast<int64_t>(receipt.reject));
    bind_text(insert.get(), 12, receipt.detail);
    bind_text(insert.get(), 13, receipt.payload_sha256);
    bind_text(insert.get(), 14, receipt.frontier_sha256_before);
    bind_text(insert.get(), 15, receipt.frontier_sha256_after);
    bind_text(insert.get(), 16, receipt.ticket_sha256);
    bind_text(insert.get(), 17, record.key_id);
    bind_text(insert.get(), 18, record.hw_fingerprint);
    api.bind_int64(insert.get(), 19, static_cast<int64_t>(record.lamport_seq));
    bind_text(insert.get(), 20, record.hmac_sha256_hex);
    api.bind_int64(insert.get(), 21, static_cast<int64_t>(wall_ns()));
    if (!step_done(insert.get(), err)) return false;
    if (out) *out = std::move(record);
    return true;
}

/* Fixed column order shared by latest_receipt() and verify_receipt_chain() so
 * a row is reconstructed exactly one way. */
constexpr const char* kReceiptColumns =
    "seq,prior_record_sha256,authority_sha256,session_id,issuer_id,issuer_seq,"
    "target_tick,kind,reject,detail,payload_sha256,frontier_before,frontier_after,"
    "ticket_sha256,receipt_sha256,key_id,hw_fingerprint,lamport_seq,hmac_sha256,"
    "record_sha256";

AdmissionReceiptRecord read_receipt_row(sqlite3_stmt* stmt) {
    const auto& api = Api::get();
    AdmissionReceiptRecord r;
    r.seq                  = static_cast<uint64_t>(api.column_int64(stmt, 0));
    r.prior_record_sha256  = column_text(stmt, 1);
    r.authority_sha256     = column_text(stmt, 2);
    r.receipt.session_id   = column_text(stmt, 3);
    r.receipt.issuer_id    = column_text(stmt, 4);
    r.receipt.issuer_seq   = static_cast<uint64_t>(api.column_int64(stmt, 5));
    r.receipt.target_tick  = static_cast<uint64_t>(api.column_int64(stmt, 6));
    r.receipt.kind         = static_cast<uint8_t>(api.column_int64(stmt, 7));
    r.receipt.reject       = static_cast<uint16_t>(api.column_int64(stmt, 8));
    r.receipt.detail       = column_text(stmt, 9);
    r.receipt.payload_sha256 = column_text(stmt, 10);
    r.receipt.frontier_sha256_before = column_text(stmt, 11);
    r.receipt.frontier_sha256_after  = column_text(stmt, 12);
    r.receipt.ticket_sha256 = column_text(stmt, 13);
    r.receipt.receipt_sha256 = column_text(stmt, 14);
    r.key_id               = column_text(stmt, 15);
    r.hw_fingerprint       = column_text(stmt, 16);
    r.lamport_seq          = static_cast<uint64_t>(api.column_int64(stmt, 17));
    r.hmac_sha256_hex      = column_text(stmt, 18);
    r.record_sha256        = column_text(stmt, 19);
    return r;
}

ReceiptChainStatus verify_receipt_chain_rows(sqlite3* db) {
    ReceiptChainStatus status;
    std::string        err;
    Stmt               select;
    if (!prepare(db, (std::string("SELECT ") + kReceiptColumns +
                      " FROM admission_receipts ORDER BY seq;").c_str(),
                 select, err)) {
        status.detail = "RED:receipt-chain-unreadable:" + err;
        return status;
    }
    const auto& api = Api::get();
    uint64_t    expected_seq = 1;
    std::string prior;
    bool        key_unavailable = false;
    int         rc = SQLITE_ROW;
    while ((rc = api.step(select.get())) == SQLITE_ROW) {
        const AdmissionReceiptRecord record = read_receipt_row(select.get());
        if (record.seq != expected_seq) {
            status.detail = "RED:receipt-chain-seq-gap:expected=" +
                            std::to_string(expected_seq) +
                            ":found=" + std::to_string(record.seq);
            return status;
        }
        if (record.prior_record_sha256 != prior) {
            status.detail = "RED:receipt-chain-prior-mismatch:seq=" +
                            std::to_string(record.seq);
            return status;
        }
        if (!record.verify()) {
            status.detail = "RED:receipt-record-invalid:seq=" +
                            std::to_string(record.seq);
            return status;
        }
        std::string     sig_detail;
        const RecordSignature sig = verify_record_signature(record, &sig_detail);
        if (sig == RecordSignature::Tampered || sig == RecordSignature::Malformed) {
            status.detail = "RED:receipt-signature:" + sig_detail + ":seq=" +
                            std::to_string(record.seq);
            return status;
        }
        if (sig == RecordSignature::Verified) ++status.signed_records;
        if (sig == RecordSignature::KeyUnavailable) key_unavailable = true;
        if (record.receipt.reject != 0) ++status.rejected_records;
        else status.latest_frontier_sha256 = record.receipt.frontier_sha256_after;
        prior                    = record.record_sha256;
        status.latest_record_sha256  = record.record_sha256;
        status.latest_receipt_sha256 = record.receipt.receipt_sha256;
        status.latest_authority_sha256 = record.authority_sha256;
        ++status.records;
        ++expected_seq;
    }
    if (rc != SQLITE_DONE) {
        status.detail = "RED:receipt-chain-scan-failed";
        return status;
    }
    status.verified = true;
    status.detail   = "OK:receipt-chain:records=" + std::to_string(status.records) +
                    ":signed=" + std::to_string(status.signed_records) +
                    (key_unavailable ? ":signature=NODATA:operator-key-absent" : "");
    return status;
}

} // namespace

AdmissionJournal::AdmissionJournal(std::string db_path)
    : impl_(std::make_unique<Impl>()) {
    impl_->path = std::move(db_path);
}

AdmissionJournal::~AdmissionJournal() {
    if (impl_ && impl_->db) {
        Api::get().close_v2(impl_->db);
        impl_->db = nullptr;
    }
}

const std::string& AdmissionJournal::path() const noexcept { return impl_->path; }

bool AdmissionJournal::initialized() const noexcept { return impl_->initialized; }

bool AdmissionJournal::open(std::string* err) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    std::string local;
    if (impl_->db != nullptr) return true;
    if (impl_->path.empty()) {
        if (err) *err = "empty-path";
        return false;
    }
    const auto& api = Api::get();
    if (api.open_v2(impl_->path.c_str(), &impl_->db,
                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        local = impl_->db ? std::string(api.errmsg(impl_->db)) : std::string("open failed");
        if (impl_->db) {
            api.close_v2(impl_->db);
            impl_->db = nullptr;
        }
        if (err) *err = local;
        return false;
    }
    api.busy_timeout(impl_->db, 5000);
    if (!exec_sql(impl_->db, kJournalSchema, local)) {
        if (err) *err = local;
        return false;
    }
    impl_->initialized = true;
    return true;
}

bool AdmissionJournal::save_frontier(const AdmissionHeads& heads, std::string* err) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (!impl_->initialized) {
        if (err) *err = "journal-not-open";
        return false;
    }
    std::string local;
    sqlite3*    db = impl_->db;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", local)) {
        if (err) *err = local;
        return false;
    }
    if (!write_frontier_rows(db, heads, local)) {
        rollback_quiet(db);
        if (err) *err = local;
        return false;
    }
    if (!exec_sql(db, "COMMIT;", local)) {
        rollback_quiet(db);
        if (err) *err = local;
        return false;
    }
    return true;
}

bool AdmissionJournal::save_checkpoint(const AdmissionHeads& heads,
                                       const AdmissionReceipt& receipt,
                                       std::string_view authority_sha256,
                                       bool             sign_record,
                                       std::string*     err) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (!impl_->initialized) {
        if (err) *err = "journal-not-open";
        return false;
    }
    std::string local;
    sqlite3*    db = impl_->db;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", local)) {
        if (err) *err = local;
        return false;
    }
    if (!write_frontier_rows(db, heads, local) ||
        !append_receipt_row(db, receipt, authority_sha256, sign_record, nullptr, local)) {
        rollback_quiet(db);
        if (err) *err = local;
        return false;
    }
    if (!exec_sql(db, "COMMIT;", local)) {
        rollback_quiet(db);
        if (err) *err = local;
        return false;
    }
    return true;
}

bool AdmissionJournal::append_receipt(const AdmissionReceipt& receipt,
                                      std::string_view authority_sha256,
                                      bool             sign_record,
                                      std::string*     err) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (!impl_->initialized) {
        if (err) *err = "journal-not-open";
        return false;
    }
    std::string local;
    sqlite3*    db = impl_->db;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", local)) {
        if (err) *err = local;
        return false;
    }
    if (!append_receipt_row(db, receipt, authority_sha256, sign_record, nullptr, local)) {
        rollback_quiet(db);
        if (err) *err = local;
        return false;
    }
    if (!exec_sql(db, "COMMIT;", local)) {
        rollback_quiet(db);
        if (err) *err = local;
        return false;
    }
    return true;
}

ReceiptChainStatus AdmissionJournal::verify_receipt_chain() const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    ReceiptChainStatus          status;
    if (!impl_->initialized) {
        status.detail = "NODATA:journal-not-open";
        return status;
    }
    return verify_receipt_chain_rows(impl_->db);
}

uint64_t AdmissionJournal::receipt_count() const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (!impl_->initialized) return 0;
    Stmt select;
    std::string local;
    if (!prepare(impl_->db, "SELECT COUNT(*) FROM admission_receipts;", select, local)) {
        return 0;
    }
    if (Api::get().step(select.get()) != SQLITE_ROW) return 0;
    return static_cast<uint64_t>(Api::get().column_int64(select.get(), 0));
}

std::optional<AdmissionReceiptRecord> AdmissionJournal::latest_receipt(std::string* err) const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (!impl_->initialized) {
        if (err) *err = "journal-not-open";
        return std::nullopt;
    }
    Stmt select;
    std::string local;
    if (!prepare(impl_->db, (std::string("SELECT ") + kReceiptColumns +
                             " FROM admission_receipts ORDER BY seq DESC LIMIT 1;").c_str(),
                 select, local)) {
        if (err) *err = local;
        return std::nullopt;
    }
    if (Api::get().step(select.get()) != SQLITE_ROW) return std::nullopt;
    return read_receipt_row(select.get());
}

bool AdmissionJournal::load_frontier(AdmissionHeads& heads, std::string* err) const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (!impl_->initialized) {
        if (err) *err = "journal-not-open";
        return false;
    }
    std::string local;
    sqlite3*    db = impl_->db;

    heads.seen.clear();
    heads.max_seq.clear();
    heads.authorized_issuers.clear();

    Stmt sel_seen;
    if (!prepare(db, "SELECT issuer_id,issuer_seq,target_tick FROM admission_seen"
                     " ORDER BY issuer_id,issuer_seq;", sel_seen, local)) {
        if (err) *err = local;
        return false;
    }
    {
        const auto& api = Api::get();
        int rc = SQLITE_ROW;
        while ((rc = api.step(sel_seen.get())) == SQLITE_ROW) {
            SeenEntry e;
            e.issuer_id  = column_text(sel_seen.get(), 0);
            e.issuer_seq = static_cast<uint64_t>(api.column_int64(sel_seen.get(), 1));
            e.target_tick = static_cast<uint64_t>(api.column_int64(sel_seen.get(), 2));
            heads.seen.insert(std::move(e));
        }
        if (rc != SQLITE_DONE) {
            if (err) *err = "seen-scan-failed";
            return false;
        }
    }

    Stmt sel_max;
    if (!prepare(db, "SELECT issuer_id,max_seq FROM admission_max_seq ORDER BY issuer_id;",
                 sel_max, local)) {
        if (err) *err = local;
        return false;
    }
    {
        const auto& api = Api::get();
        int rc = SQLITE_ROW;
        while ((rc = api.step(sel_max.get())) == SQLITE_ROW) {
            heads.max_seq.emplace(column_text(sel_max.get(), 0),
                                  static_cast<uint64_t>(api.column_int64(sel_max.get(), 1)));
        }
        if (rc != SQLITE_DONE) {
            if (err) *err = "max-seq-scan-failed";
            return false;
        }
    }

    Stmt sel_meta;
    if (!prepare(db, "SELECT key,value FROM admission_meta;", sel_meta, local)) {
        if (err) *err = local;
        return false;
    }
    {
        const auto& api = Api::get();
        int rc = SQLITE_ROW;
        while ((rc = api.step(sel_meta.get())) == SQLITE_ROW) {
            const std::string key   = column_text(sel_meta.get(), 0);
            const std::string value = column_text(sel_meta.get(), 1);
            uint64_t          num   = 0;
            try {
                num = static_cast<uint64_t>(std::stoull(value));
            } catch (...) {
                if (err) *err = "meta-not-numeric:" + key;
                return false;
            }
            if (key == "current_tick") heads.current_tick = num;
            else if (key == "topology_epoch") heads.topology_epoch = num;
            else if (key == "seen_limit") heads.seen_limit = static_cast<size_t>(num);
            else if (key == "next_auto_seq") heads.next_auto_seq = num;
        }
        if (rc != SQLITE_DONE) {
            if (err) *err = "meta-scan-failed";
            return false;
        }
    }

    /* Reconstruction is exact: next_auto_seq is persisted verbatim. The CPN
     * integration re-bases it against the auto issuer's max_seq after load;
     * the journal itself must not silently rewrite frontier state. */
    const ReceiptChainStatus chain = verify_receipt_chain_rows(db);
    /* Never key the gate on records>0: a chain whose FIRST record is invalid
     * fails before records is incremented, and an empty chain is verified. */
    if (!chain.verified) {
        if (err) *err = chain.detail;
        return false;
    }
    if (chain.records > 0 && !chain.latest_frontier_sha256.empty() &&
        chain.latest_frontier_sha256 != admission_frontier_digest(heads)) {
        if (err) {
            *err = "RED:frontier-receipt-mismatch:receipt=" +
                   chain.latest_frontier_sha256 +
                   ":loaded=" + admission_frontier_digest(heads);
        }
        return false;
    }
    return true;
}

EffectClaimResult AdmissionJournal::claim_effect(const EffectClaimKey& key, std::string* err) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    EffectClaimResult result;
    if (!impl_->initialized) {
        result.verdict = EffectClaimVerdict::NoData;
        result.detail  = "journal-not-open";
        return result;
    }
    std::string local;
    sqlite3*    db = impl_->db;
    const std::string claim_sha = sha256_hex("claim|" + key.canonical());

    Stmt insert;
    if (!prepare(db, "INSERT INTO admission_effects"
                     "(session_id,tool_use_id,slot,claim_sha256,claimed_ns)"
                     " VALUES(?1,?2,?3,?4,?5) ON CONFLICT DO NOTHING;",
                 insert, local)) {
        result.verdict = EffectClaimVerdict::NoData;
        result.detail  = local;
        if (err) *err = local;
        return result;
    }
    const auto& api = Api::get();
    bind_text(insert.get(), 1, key.session_id);
    bind_text(insert.get(), 2, key.tool_use_id);
    api.bind_int64(insert.get(), 3, static_cast<int64_t>(key.slot));
    bind_text(insert.get(), 4, claim_sha);
    api.bind_int64(insert.get(), 5, static_cast<int64_t>(wall_ns()));
    if (!step_done(insert.get(), local)) {
        result.verdict = EffectClaimVerdict::NoData;
        result.detail  = local;
        if (err) *err = local;
        return result;
    }
    if (api.changes(db) == 1) {
        result.verdict     = EffectClaimVerdict::Won;
        result.detail      = "inserted";
        result.claim_sha256 = claim_sha;
        return result;
    }

    /* Lost the race (or a restart replay): report the durable winner. */
    Stmt select;
    if (!prepare(db, "SELECT claim_sha256 FROM admission_effects"
                     " WHERE session_id=?1 AND tool_use_id=?2 AND slot=?3;",
                 select, local)) {
        result.verdict = EffectClaimVerdict::NoData;
        result.detail  = local;
        if (err) *err = local;
        return result;
    }
    bind_text(select.get(), 1, key.session_id);
    bind_text(select.get(), 2, key.tool_use_id);
    api.bind_int64(select.get(), 3, static_cast<int64_t>(key.slot));
    const int rc = api.step(select.get());
    if (rc != SQLITE_ROW) {
        result.verdict = EffectClaimVerdict::NoData;
        result.detail  = "conflict-row-unreadable";
        return result;
    }
    result.verdict      = EffectClaimVerdict::AlreadyClaimed;
    result.detail       = "durable-row-exists";
    result.claim_sha256 = column_text(select.get(), 0);
    return result;
}

uint64_t AdmissionJournal::effect_executions(const EffectClaimKey& key,
                                             std::string* err) const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (!impl_->initialized) {
        if (err) *err = "journal-not-open";
        return 0;
    }
    std::string local;
    Stmt        select;
    if (!prepare(impl_->db, "SELECT COUNT(*) FROM admission_effects"
                           " WHERE session_id=?1 AND tool_use_id=?2 AND slot=?3;",
                 select, local)) {
        if (err) *err = local;
        return 0;
    }
    const auto& api = Api::get();
    bind_text(select.get(), 1, key.session_id);
    bind_text(select.get(), 2, key.tool_use_id);
    api.bind_int64(select.get(), 3, static_cast<int64_t>(key.slot));
    if (api.step(select.get()) != SQLITE_ROW) {
        if (err) *err = "effect-count-unreadable";
        return 0;
    }
    return static_cast<uint64_t>(api.column_int64(select.get(), 0));
}

std::string EffectClaimKey::canonical() const {
    std::string out;
    append_field(out, "session", session_id);
    append_field(out, "tool_use", tool_use_id);
    append_u64(out, "slot", slot);
    return out;
}

bool EffectClaimKey::operator<(const EffectClaimKey& other) const noexcept {
    if (session_id != other.session_id) return session_id < other.session_id;
    if (tool_use_id != other.tool_use_id) return tool_use_id < other.tool_use_id;
    return slot < other.slot;
}

const char* effect_claim_verdict_name(EffectClaimVerdict verdict) noexcept {
    switch (verdict) {
        case EffectClaimVerdict::Won:            return "won";
        case EffectClaimVerdict::AlreadyClaimed: return "already-claimed";
        case EffectClaimVerdict::NoData:         return "nodata";
    }
    return "unknown";
}

EffectClaimTable::EffectClaimTable(std::shared_ptr<AdmissionJournal> journal)
    : journal_(std::move(journal)) {}

EffectClaimResult EffectClaimTable::claim(const EffectClaimKey& key, std::string* err) {
    if (journal_) {
        EffectClaimResult durable = journal_->claim_effect(key, err);
        if (durable.verdict == EffectClaimVerdict::Won) claimed_.insert(key);
        return durable;
    }
    EffectClaimResult result;
    if (claimed_.find(key) != claimed_.end()) {
        result.verdict      = EffectClaimVerdict::AlreadyClaimed;
        result.detail       = "in-memory";
        result.claim_sha256 = sha256_hex("claim|" + key.canonical());
        return result;
    }
    claimed_.insert(key);
    result.verdict      = EffectClaimVerdict::Won;
    result.detail       = "in-memory";
    result.claim_sha256 = sha256_hex("claim|" + key.canonical());
    return result;
}

uint64_t EffectClaimTable::executions(const EffectClaimKey& key, std::string* err) const {
    if (journal_) return journal_->effect_executions(key, err);
    return claimed_.find(key) != claimed_.end() ? 1u : 0u;
}

/* ===========================================================================
 * 4. Capability algebra
 * ========================================================================= */

const char* capability_bit_name(CapabilityBit bit) noexcept {
    switch (bit) {
        case CapabilityBit::None:          return "none";
        case CapabilityBit::Read:          return "read";
        case CapabilityBit::Write:         return "write";
        case CapabilityBit::Execute:       return "execute";
        case CapabilityBit::LeaseMint:     return "lease_mint";
        case CapabilityBit::ActuatorWrite: return "actuator_write";
        case CapabilityBit::EvidenceSeal:  return "evidence_seal";
        case CapabilityBit::StopAuthority: return "stop_authority";
        case CapabilityBit::AdmissionVeto: return "admission_veto";
        case CapabilityBit::Delegate:      return "delegate";
        case CapabilityBit::Replay:        return "replay";
        case CapabilityBit::NetworkEgress: return "network_egress";
    }
    return "unknown";
}

CapabilityMask CapabilityMask::of(std::initializer_list<CapabilityBit> bits) noexcept {
    CapabilityMask m;
    for (CapabilityBit b : bits) m.bits |= static_cast<uint64_t>(b);
    return m;
}

bool CapabilityMask::holds(CapabilityBit bit) const noexcept {
    return (bits & static_cast<uint64_t>(bit)) == static_cast<uint64_t>(bit);
}

bool CapabilityMask::holds_all(CapabilityMask required) const noexcept {
    return (bits & required.bits) == required.bits;
}

CapabilityMask CapabilityMask::intersect(CapabilityMask other) const noexcept {
    return CapabilityMask{bits & other.bits};
}

CapabilityMask child_mask(CapabilityMask parent, CapabilityMask requested) noexcept {
    return CapabilityMask{parent.bits & requested.bits};
}

const char* grant_verdict_code_name(GrantVerdictCode code) noexcept {
    switch (code) {
        case GrantVerdictCode::Granted:                 return "granted";
        case GrantVerdictCode::Amplification:           return "amplification";
        case GrantVerdictCode::GrantedOutsideRequested: return "granted-outside-requested";
    }
    return "unknown";
}

GrantVerdict validate_grant(CapabilityMask parent,
                            CapabilityMask requested,
                            CapabilityMask granted) noexcept {
    GrantVerdict v;
    /* A request may exceed the parent: it is simply not grantable, because
     * child(requested) = parent & requested. What must never happen is a
     * GRANTED bit outside the request or outside the parent. */
    if ((granted.bits & ~requested.bits) != 0) {
        v.code   = GrantVerdictCode::GrantedOutsideRequested;
        v.detail = "granted-bits-not-requested";
        return v;
    }
    if ((granted.bits & ~parent.bits) != 0) {
        v.code   = GrantVerdictCode::Amplification;
        v.detail = "granted-bits-not-in-parent";
        return v;
    }
    v.code   = GrantVerdictCode::Granted;
    v.detail = "intersection-only";
    return v;
}

const char* singleton_authority_name(SingletonAuthority authority) noexcept {
    switch (authority) {
        case SingletonAuthority::StopAuthority: return "stop_authority";
        case SingletonAuthority::ActuatorBus:   return "actuator_bus";
        case SingletonAuthority::EvidenceSealer: return "evidence_sealer";
        case SingletonAuthority::AdmissionVeto: return "admission_veto";
        case SingletonAuthority::Count:         break;
    }
    return "unknown";
}

const char* registry_code_name(RegistryCode code) noexcept {
    switch (code) {
        case RegistryCode::Ok:                        return "ok";
        case RegistryCode::DuplicateHolder:           return "duplicate-holder";
        case RegistryCode::UnknownParent:             return "unknown-parent";
        case RegistryCode::Amplification:             return "amplification";
        case RegistryCode::GrantedOutsideRequested:   return "granted-outside-requested";
        case RegistryCode::SingletonDualOwner:        return "singleton-dual-owner";
        case RegistryCode::SingletonUndeclaredVacancy: return "singleton-undeclared-vacancy";
        case RegistryCode::SingletonUnknownHolder:    return "singleton-unknown-holder";
        case RegistryCode::InvalidManifest:           return "invalid-manifest";
    }
    return "unknown";
}

namespace {

std::optional<CapabilityBit> required_bit(SingletonAuthority authority) {
    switch (authority) {
        case SingletonAuthority::StopAuthority:  return CapabilityBit::StopAuthority;
        case SingletonAuthority::ActuatorBus:    return CapabilityBit::ActuatorWrite;
        case SingletonAuthority::EvidenceSealer: return CapabilityBit::EvidenceSeal;
        case SingletonAuthority::AdmissionVeto:  return CapabilityBit::AdmissionVeto;
        case SingletonAuthority::Count:          break;
    }
    return std::nullopt;
}

} // namespace

CapabilityRegistry::CapabilityRegistry() {
    for (uint8_t i = 0; i < static_cast<uint8_t>(SingletonAuthority::Count); ++i) {
        const auto kind = static_cast<SingletonAuthority>(i);
        SingletonSlot slot;
        slot.kind   = kind;
        slot.status = SingletonStatus::VacantUndeclared;
        singletons_.emplace(kind, std::move(slot));
    }
}

size_t CapabilityRegistry::holder_count() const noexcept { return holders_.size(); }

RegistryResult CapabilityRegistry::grant(const CapabilityManifest& manifest) {
    if (manifest.holder_id.empty()) {
        return {RegistryCode::InvalidManifest, "empty-holder-id"};
    }
    if (holders_.find(manifest.holder_id) != holders_.end()) {
        return {RegistryCode::DuplicateHolder, "holder-exists:" + manifest.holder_id};
    }
    CapabilityMask parent_mask{std::numeric_limits<uint64_t>::max()};
    if (!manifest.parent_id.empty()) {
        const auto parent = holders_.find(manifest.parent_id);
        if (parent == holders_.end()) {
            return {RegistryCode::UnknownParent, "parent-missing:" + manifest.parent_id};
        }
        parent_mask = parent->second.granted;
    }
    const GrantVerdict verdict =
        validate_grant(parent_mask, manifest.requested, manifest.granted);
    if (!verdict.granted()) {
        switch (verdict.code) {
            case GrantVerdictCode::Amplification:
                return {RegistryCode::Amplification, verdict.detail};
            case GrantVerdictCode::GrantedOutsideRequested:
                return {RegistryCode::GrantedOutsideRequested, verdict.detail};
            case GrantVerdictCode::Granted:
                break;
        }
    }

    holders_.emplace(manifest.holder_id,
                     Holder{manifest.holder_id, manifest.parent_id, manifest.granted});

    /* Singleton claims are part of the same manifest: any failure rolls the
     * whole manifest back, so a manifest never half-registers. */
    std::vector<SingletonAuthority> claimed;
    for (SingletonAuthority authority : manifest.singletons) {
        const RegistryResult r = claim_singleton(authority, manifest.holder_id);
        if (!r.ok()) {
            for (SingletonAuthority undo : claimed) {
                SingletonSlot& slot = singletons_[undo];
                if (slot.status == SingletonStatus::Held && slot.holder_id == manifest.holder_id) {
                    slot.status = SingletonStatus::VacantUndeclared;
                    slot.holder_id.clear();
                }
            }
            holders_.erase(manifest.holder_id);
            return r;
        }
        claimed.push_back(authority);
    }
    return {RegistryCode::Ok, "granted"};
}

RegistryResult CapabilityRegistry::claim_singleton(SingletonAuthority authority,
                                                   std::string_view holder_id) {
    if (authority >= SingletonAuthority::Count) {
        return {RegistryCode::InvalidManifest, "unknown-authority"};
    }
    const auto holder = holders_.find(std::string(holder_id));
    if (holder == holders_.end()) {
        return {RegistryCode::SingletonUnknownHolder,
                "holder-not-registered:" + std::string(holder_id)};
    }
    const std::optional<CapabilityBit> bit = required_bit(authority);
    if (bit.has_value() && !holder->second.granted.holds(*bit)) {
        return {RegistryCode::Amplification,
                "singleton-without-capability:" + std::string(singleton_authority_name(authority))};
    }
    SingletonSlot& slot = singletons_[authority];
    if (slot.status == SingletonStatus::Held) {
        if (slot.holder_id == holder_id) {
            return {RegistryCode::Ok, "already-held-by-same-holder"};
        }
        return {RegistryCode::SingletonDualOwner,
                "authority=" + std::string(singleton_authority_name(authority)) +
                    " held_by=" + slot.holder_id + " rejected=" + std::string(holder_id)};
    }
    slot.status       = SingletonStatus::Held;
    slot.holder_id    = std::string(holder_id);
    slot.vacancy_reason.clear();
    return {RegistryCode::Ok, "claimed"};
}

RegistryResult CapabilityRegistry::release_singleton(SingletonAuthority authority,
                                                     std::string_view holder_id) {
    SingletonSlot& slot = singletons_[authority];
    if (slot.status != SingletonStatus::Held || slot.holder_id != holder_id) {
        return {RegistryCode::SingletonDualOwner,
                "release-by-non-holder:" + std::string(holder_id)};
    }
    slot.status = SingletonStatus::VacantUndeclared;
    slot.holder_id.clear();
    return {RegistryCode::Ok, "released"};
}

RegistryResult CapabilityRegistry::declare_vacancy(SingletonAuthority authority,
                                                   std::string reason) {
    SingletonSlot& slot = singletons_[authority];
    if (slot.status == SingletonStatus::Held) {
        return {RegistryCode::InvalidManifest,
                "vacancy-declared-while-held:" + slot.holder_id};
    }
    if (reason.empty()) {
        return {RegistryCode::InvalidManifest, "vacancy-reason-required"};
    }
    slot.status         = SingletonStatus::VacantDeclared;
    slot.vacancy_reason = std::move(reason);
    return {RegistryCode::Ok, "vacancy-declared"};
}

SingletonSlot CapabilityRegistry::singleton(SingletonAuthority authority) const {
    const auto it = singletons_.find(authority);
    if (it == singletons_.end()) {
        SingletonSlot slot;
        slot.kind   = authority;
        slot.status = SingletonStatus::VacantUndeclared;
        return slot;
    }
    return it->second;
}

std::optional<CapabilityMask> CapabilityRegistry::mask_of(std::string_view holder_id) const {
    const auto it = holders_.find(std::string(holder_id));
    if (it == holders_.end()) return std::nullopt;
    return it->second.granted;
}

std::optional<std::string> CapabilityRegistry::parent_of(std::string_view holder_id) const {
    const auto it = holders_.find(std::string(holder_id));
    if (it == holders_.end()) return std::nullopt;
    return it->second.parent_id;
}

std::string CapabilityRegistry::digest() const {
    std::string out;
    append_u64(out, "holders", holders_.size());
    for (const auto& [id, holder] : holders_) {
        append_field(out, "holder", id);
        append_field(out, "parent", holder.parent_id);
        append_u64(out, "granted", holder.granted.bits);
    }
    append_u64(out, "singletons", singletons_.size());
    for (const auto& [kind, slot] : singletons_) {
        append_u64(out, "kind", static_cast<uint64_t>(kind));
        append_u64(out, "status", static_cast<uint64_t>(slot.status));
        append_field(out, "holder", slot.holder_id);
        append_field(out, "vacancy", slot.vacancy_reason);
    }
    return sha256_hex(out);
}

std::vector<RegistryResult> CapabilityRegistry::audit() const {
    std::vector<RegistryResult> out;
    for (const auto& [kind, slot] : singletons_) {
        if (slot.status == SingletonStatus::VacantUndeclared) {
            out.push_back({RegistryCode::SingletonUndeclaredVacancy,
                           std::string(singleton_authority_name(kind))});
        }
    }
    return out;
}

std::vector<RegistryResult> CapabilityRegistry::detect_collisions(
    const std::vector<CapabilityManifest>& manifests) {
    std::vector<RegistryResult> out;
    std::map<SingletonAuthority, std::string> owners;
    for (const CapabilityManifest& manifest : manifests) {
        if (manifest.holder_id.empty()) {
            out.push_back({RegistryCode::InvalidManifest, "empty-holder-id"});
            continue;
        }
        for (SingletonAuthority authority : manifest.singletons) {
            const auto it = owners.find(authority);
            if (it == owners.end()) {
                owners.emplace(authority, manifest.holder_id);
            } else if (it->second != manifest.holder_id) {
                out.push_back({RegistryCode::SingletonDualOwner,
                               std::string(singleton_authority_name(authority)) +
                                   " claimed by " + it->second + " and " + manifest.holder_id});
            }
        }
    }
    return out;
}

/* ===========================================================================
 * 5. Admission receipt
 * ========================================================================= */

std::string AdmissionReceipt::canonical() const {
    std::string out;
    append_field(out, "schema", schema);
    append_field(out, "session", session_id);
    append_field(out, "issuer", issuer_id);
    append_u64(out, "seq", issuer_seq);
    append_u64(out, "tick", target_tick);
    append_u64(out, "kind", kind);
    append_u64(out, "reject", reject);
    append_field(out, "detail", detail);
    append_field(out, "payload", payload_sha256);
    append_field(out, "frontier_before", frontier_sha256_before);
    append_field(out, "frontier_after", frontier_sha256_after);
    append_field(out, "ticket", ticket_sha256);
    return out;
}

std::string AdmissionReceipt::compute_sha256() const { return sha256_hex(canonical()); }

bool AdmissionReceipt::verify() const noexcept {
    if (!is_hex64(receipt_sha256)) return false;
    return receipt_sha256 == compute_sha256();
}

AdmissionReceipt make_admission_receipt(const AdmissionRequest& request,
                                        const AdmitResult& result,
                                        std::string_view frontier_sha256_before,
                                        std::string_view frontier_sha256_after) {
    AdmissionReceipt r;
    r.session_id             = request.session_id;
    r.issuer_id              = request.issuer_id;
    r.issuer_seq             = request.issuer_seq;
    r.target_tick            = request.target_tick;
    r.kind                   = request.kind;
    r.reject                 = static_cast<uint16_t>(result.reject);
    r.detail                 = result.detail;
    r.payload_sha256         = sha256_hex(request.payload);
    r.frontier_sha256_before = std::string(frontier_sha256_before);
    r.frontier_sha256_after  = std::string(frontier_sha256_after);
    r.ticket_sha256          = result.ticket.ticket_sha256;
    r.receipt_sha256         = r.compute_sha256();
    return r;
}

bool verify_admission_receipt(const AdmissionReceipt& receipt) noexcept {
    return receipt.verify();
}

/* ===========================================================================
 * 5. Durable admission receipt record
 * ========================================================================= */

const char* record_signature_name(RecordSignature sig) noexcept {
    switch (sig) {
        case RecordSignature::Unsigned:       return "unsigned";
        case RecordSignature::Verified:       return "verified";
        case RecordSignature::Tampered:       return "tampered";
        case RecordSignature::KeyUnavailable: return "key-unavailable";
        case RecordSignature::Malformed:      return "malformed";
    }
    return "unknown";
}

std::string AdmissionReceiptRecord::payload() const {
    std::string out;
    append_field(out, "schema", schema);
    append_u64(out, "seq", seq);
    append_field(out, "prior", prior_record_sha256);
    append_field(out, "authority", authority_sha256);
    append_field(out, "receipt", receipt.receipt_sha256);
    append_field(out, "receipt_canonical", receipt.canonical());
    return out;
}

std::string AdmissionReceiptRecord::canonical() const {
    std::string out = payload();
    append_field(out, "key_id", key_id);
    append_field(out, "hw", hw_fingerprint);
    append_u64(out, "lamport", lamport_seq);
    append_field(out, "hmac", hmac_sha256_hex);
    return out;
}

std::string AdmissionReceiptRecord::compute_sha256() const { return sha256_hex(canonical()); }

bool AdmissionReceiptRecord::verify() const noexcept {
    if (!is_hex64(record_sha256)) return false;
    if (record_sha256 != compute_sha256()) return false;
    return receipt.verify();
}

RecordSignature verify_record_signature(const AdmissionReceiptRecord& record,
                                        std::string* detail) {
    if (record.hmac_sha256_hex.empty()) {
        if (detail) *detail = "NODATA:unsigned-no-operator-key";
        return RecordSignature::Unsigned;
    }
    cyber::auth::SignedEnvelope env;
    env.key_id            = record.key_id;
    env.hw_fingerprint    = record.hw_fingerprint;
    env.lamport_seq       = record.lamport_seq;
    env.canonical_payload = record.payload();
    env.hmac_sha256_hex   = record.hmac_sha256_hex;
    std::string why;
    switch (cyber::auth::verify_envelope(env, &why)) {
        case cyber::auth::VerifyOutcome::Verified:
            if (detail) *detail = why;
            return RecordSignature::Verified;
        case cyber::auth::VerifyOutcome::Tampered:
            if (detail) *detail = why;
            return RecordSignature::Tampered;
        case cyber::auth::VerifyOutcome::KeyUnavailable:
            if (detail) *detail = why;
            return RecordSignature::KeyUnavailable;
        case cyber::auth::VerifyOutcome::MalformedEnvelope:
            if (detail) *detail = why;
            return RecordSignature::Malformed;
    }
    if (detail) *detail = "unknown";
    return RecordSignature::Malformed;
}

} // namespace cyber::admission
