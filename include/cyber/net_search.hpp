#pragma once

#include "cyber/web_research.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace cyber::kg {
class TransferLedger;
}

namespace cyber::net_search {

/* ============================================================================
 * 1. AVX2 `webl` Trigram + Fixed-Point Q20 BM25 Search Index
 * ============================================================================ */

constexpr uint32_t WEBL_MAX_DOCS             = 4096u;
constexpr uint32_t WEBL_MAX_TRIGRAMS_PER_DOC = 512u;
constexpr int32_t  WEBL_Q20_SHIFT            = 20;
constexpr int64_t  WEBL_Q20_ONE              = (1LL << 20);

/* Quarantine precedence: BLOCKLIST > PII > EVAL_OVERLAP > POISON > ROBOTS */
enum QuarantineFlag : uint32_t {
    QUARANTINE_NONE         = 0u,
    QUARANTINE_BLOCKLIST    = 1u << 0,
    QUARANTINE_PII          = 1u << 1,
    QUARANTINE_EVAL_OVERLAP = 1u << 2,
    QUARANTINE_POISON       = 1u << 3,
    QUARANTINE_ROBOTS       = 1u << 4
};

const char* highest_quarantine_reason(uint32_t mask) noexcept;

/* Per-result provenance tuple required by Plan 08 §1.4 / REQ-08.2-03. Every
 * `webl` result must carry all five fields; a result that cannot name them is
 * `NODATA:no-provenance` (CW_SEARCH_NO_PROVENANCE). */
struct SearchProvenance {
    std::string repo_uid;
    std::string generation;
    std::string file;
    std::string symbol_uid;
    std::string rights_class;
};

struct WeblHit {
    uint32_t doc_idx          = 0;
    uint64_t doc_id           = 0;
    uint64_t content_sha      = 0;
    int64_t  score_q20        = 0;
    uint32_t matched_trigrams = 0;
};

/* Trigram extraction (lowercase ASCII, insertion-sorted deduplicated, capped at max_trigrams) */
std::vector<uint32_t> extract_trigrams(std::string_view text,
                                       uint32_t max_trigrams = WEBL_MAX_TRIGRAMS_PER_DOC);

/* Bit-identical sorted uint32_t posting intersection: scalar & 8-wide AVX2 merge-path */
size_t intersect_sorted_scalar(const uint32_t* a, size_t na,
                               const uint32_t* b, size_t nb,
                               uint32_t* out) noexcept;

size_t intersect_sorted_avx2(const uint32_t* a, size_t na,
                             const uint32_t* b, size_t nb,
                             uint32_t* out) noexcept;

/* Deterministic integer ln in Q20 fixed-point and Q20 BM25 (k1 ~ 2.2, b ~ 0.3) */
int64_t fixed_ln_q20(uint64_t x_q20) noexcept;
int64_t bm25_term_score_q20(uint32_t tf, uint32_t df, uint32_t n_docs,
                            uint32_t doc_len, uint32_t avg_doc_len) noexcept;

/* 4-way interleaved FNV-1a 256-bit snapshot hash */
std::array<uint64_t, 4> fnv1a_4way_snapshot(const void* data, size_t len) noexcept;

class WeblIndex {
public:
    WeblIndex() = default;

    uint32_t upsert(uint64_t doc_id,
                    std::string_view uri,
                    std::string_view title,
                    std::string_view text,
                    uint32_t quarantine_mask = QUARANTINE_NONE);

    uint32_t upsert_with_provenance(uint64_t doc_id,
                                    std::string_view uri,
                                    std::string_view title,
                                    std::string_view text,
                                    const SearchProvenance& provenance,
                                    uint32_t quarantine_mask = QUARANTINE_NONE);

    bool set_quarantine(uint64_t doc_id, uint32_t mask) noexcept;
    uint32_t get_quarantine(uint64_t doc_id) const noexcept;
    SearchProvenance get_provenance(uint64_t doc_id) const noexcept;

    std::vector<WeblHit> search(std::string_view query,
                                size_t top_k = 10,
                                bool use_avx2 = true) const;

    std::array<uint64_t, 4> snapshot_sha() const noexcept;
    size_t doc_count() const noexcept { return docs_.size(); }
    uint64_t evictions() const noexcept { return evictions_; }

private:
    struct DocEntry {
        uint32_t doc_idx         = 0;
        uint64_t doc_id          = 0;
        uint64_t content_sha     = 0;
        uint64_t lru_tick        = 0;
        uint32_t length_tokens   = 0;
        uint32_t quarantine_mask = 0;
        std::string uri;
        std::string title;
        SearchProvenance provenance;
        std::vector<uint32_t> trigrams;
        std::vector<uint32_t> trigram_tf;
    };

    struct PostingList {
        uint32_t trigram = 0;
        std::vector<uint32_t> doc_indices;
    };

    void remove_doc_from_postings(uint32_t doc_idx);
    void insert_doc_into_postings(uint32_t doc_idx);
    const std::vector<uint32_t>* find_postings(uint32_t trigram) const noexcept;

    std::vector<DocEntry>    docs_;
    std::vector<PostingList> postings_; /* Sorted by trigram */
    uint64_t                 lru_clock_ = 0;
    uint64_t                 evictions_ = 0;
};

/* ============================================================================
 * 2. Five-Point Deny-Before-Socket Network Rails
 * ============================================================================ */

enum class NetRailError : uint32_t {
    OK       = 0,
    EDENY    = 1,
    ETLS     = 2,
    EDNS     = 3,
    ETCP     = 4,
    EHTTP    = 5,
    EBUDGET  = 6,
    ETIMEOUT = 7,
    ERECEIPT = 8
};

const char* net_rail_error_name(NetRailError err) noexcept;

struct NetTurnBudget {
    uint32_t max_requests  = 16;
    uint64_t max_bytes     = 2u * 1024u * 1024u;
    uint64_t max_wall_ms   = 10000;
    uint32_t used_requests = 0;
    uint64_t used_bytes    = 0;
    uint64_t used_wall_ms  = 0;
};

struct NetCallReceipt {
    uint64_t     seq           = 0;
    uint64_t     ts_ns         = 0;
    std::string  url;
    std::string  resolved_ip;
    std::string  gate_stage;
    NetRailError error_code    = NetRailError::OK;
    std::string  reason;
    uint64_t     bytes_fetched = 0;
    uint64_t     wall_ms       = 0;
    std::string  signature_hmac_sha256;
};

class Decontam13Index {
public:
    void add_eval_corpus(std::string_view text);
    size_t check_overlap(std::string_view candidate_text) const noexcept;
    bool is_contaminated(std::string_view candidate_text) const noexcept {
        return check_overlap(candidate_text) > 0;
    }
    size_t shingle_count() const noexcept { return eval_shingles_.size(); }

private:
    std::unordered_set<uint64_t> eval_shingles_;
};

class NetRails {
public:
    explicit NetRails(std::string signing_key = "cyber-net-rails-hmac-v2",
                      NetTurnBudget budget = {});

    void allow_host(std::string_view host);
    void add_eval_corpus(std::string_view text) { decontam_.add_eval_corpus(text); }
    void reset_turn_budget(const NetTurnBudget& budget) { budget_ = budget; }

    /* Gate 1: HTTPS + host allowlist */
    NetRailError gate_deny_before_resolve(std::string_view url,
                                          std::string& out_host,
                                          std::string& out_reason) const;

    /* Gate 2: SSRF blocklist (127/8, 10/8, 172.16/12, 192.168/16, 169.254/16,
     * 100.64/10, 224/4, 240/4, ::1, fe80::/10, fc00::/7, ff00::/8, etc.) */
    NetRailError gate_deny_before_connect(std::string_view ip_str,
                                          std::string& out_reason) const;

    /* Redirect gate: confines a 3xx Location to the exact host of the request
     * (and to the allowlist when one is configured) *before* the redirect
     * target is fetched.  Resolves absolute, scheme-relative, root-relative and
     * path-relative locations; refuses http://, non-https, foreign hosts and
     * unparseable targets.  On OK `out_target` is the canonical URL the caller
     * may fetch next; on refusal it is empty and `out_reason` is typed. */
    NetRailError gate_deny_redirect(std::string_view request_url,
                                    std::string_view location,
                                    std::string& out_target,
                                    std::string& out_reason) const;

    /* Gate 3: Query term classifier (term/offensive-cyber, term/harm, term/unreadable) */
    NetRailError gate_deny_before_request(std::string_view query_terms,
                                          std::string& out_reason) const;

    /* Gate 4: Content quarantine + FNV 13-gram decontam13 */
    NetRailError gate_deny_before_ingest(std::string_view payload,
                                         uint32_t& out_quarantine_mask,
                                         std::string& out_reason) const;

    /* Gate 5: Turn budget (requests, bytes, wall-time) */
    NetRailError gate_turn_budget(uint64_t add_bytes,
                                  uint64_t add_wall_ms,
                                  std::string& out_reason);

    /* Single audited rail seam executing all 5 gates and emitting a signed receipt */
    NetCallReceipt audited_fetch(std::string_view url,
                                 std::string_view resolved_ip,
                                 std::string_view query_terms,
                                 std::string_view payload,
                                 uint64_t wall_ms = 10);

    bool verify_receipt(const NetCallReceipt& r) const;
    const std::vector<NetCallReceipt>& receipts() const noexcept { return receipts_; }
    const NetTurnBudget& budget() const noexcept { return budget_; }

private:
    NetCallReceipt sign_and_record(std::string_view url,
                                   std::string_view resolved_ip,
                                   std::string_view stage,
                                   NetRailError err,
                                   std::string_view reason,
                                   uint64_t bytes_fetched,
                                   uint64_t wall_ms);

    std::string                 signing_key_;
    NetTurnBudget               budget_;
    std::vector<std::string>    allowlist_;
    Decontam13Index             decontam_;
    std::vector<NetCallReceipt> receipts_;
    uint64_t                    seq_ = 0;
};

/* ============================================================================
 * 2b. Web-Search Backend Rails
 *
 * A pluggable search backend never touches the network without passing the
 * five-point rails. This slice ships the interface, a deterministic offline
 * mock, and a typed NODATA stub. No network call is made here.
 * ============================================================================ */

/* "" when the provenance tuple is complete and the rights class is usable;
 * "NODATA:no-provenance" when any of the five fields is empty;
 * "NODATA:rights-unknown" when the rights sidecar is absent/unrecognised;
 * "RED:RIGHTS_UNKNOWN" for quarantine/UnknownQuarantine material. */
std::string check_search_provenance(const SearchProvenance& p, bool serving = true) noexcept;

/* Rights gate for indexing/serving one document (REQ-08.2-01/02,
 * CW_RIGHTS_INDEX_INGEST).  An unknown/quarantine rights class is
 * metadata-only and never indexed into a context or training queue. */
struct RightsIngestGate {
    bool        indexed = false;
    bool        metadata_only = false;
    std::string code; /* "OK" | "NODATA:rights-unknown" | "RED:RIGHTS_UNKNOWN" */
    std::string detail;
};

RightsIngestGate gate_rights_for_ingest(std::string_view rights_class);

/* One ranked document. `snippet` is untrusted web data: it is sanitized and
 * never interpreted as an instruction. */
struct WebDoc {
    std::string title;
    std::string url;
    std::string snippet;
    int64_t     score_q20       = 0;
    uint64_t    fetched_at_ns   = 0;
    uint32_t    quarantine_mask = QUARANTINE_NONE;
    bool        sanitized       = false;
    /* Result provenance (repo_uid, generation, file, symbol_uid, rights_class). */
    SearchProvenance provenance{};
};

/* Typed result: `ok` is true only when at least one doc survived the rails,
 * the budget and the injection quarantine. Otherwise `nodata` is a typed
 * "NODATA:<reason>" string, never a silent empty success. */
struct SearchResult {
    bool                ok = false;
    std::vector<WebDoc> docs;
    std::string         nodata;
    uint64_t            bytes_used = 0;
    uint64_t            elapsed_ms = 0;
    bool                truncated = false;
    bool                cache_hit = false;
    uint32_t            quarantined_docs = 0;
};

/* Per-query byte/time budget, response cap, timeout and retry policy. */
struct SearchBudget {
    uint64_t max_bytes          = 512u * 1024u;
    uint64_t max_wall_ms        = 5000;
    uint64_t response_size_cap  = 256u * 1024u;
    uint32_t timeout_ms         = 3000;
    uint32_t max_retries        = 2;
    uint32_t retry_backoff_ms   = 0; /* 0 = no sleep (tests); exponential otherwise */
};

/* Deterministic Q20 BM25 ranking over the existing WeblIndex. `use_avx2`
 * selects the AVX2 posting intersection or its scalar oracle. */
std::vector<WebDoc> rank_documents(std::string_view query,
                                  const std::vector<WebDoc>& docs,
                                  size_t max_results,
                                  bool use_avx2 = true);

/* Live call counters for the production webl kernels.  A test or self-check
 * can prove the AVX2 path and scalar oracle were both actually reached
 * rather than inferring reachability from a symbol table. */
struct WebSearchKernelCounters {
    uint64_t rank_queries         = 0;
    uint64_t index_searches       = 0;
    uint64_t avx2_intersections   = 0;
    uint64_t scalar_intersections = 0;
};

WebSearchKernelCounters web_search_kernel_counters() noexcept;
void reset_web_search_kernel_counters() noexcept;

/* Production web-search helper for already-fetched candidate documents.
 * Enforces the rights/provenance gate (`index_document_with_rights`), ranks
 * through the webl AVX2 kernel, cross-checks the result with the scalar
 * oracle, and returns a SHA-256 over the ordered result provenance tuple.
 * A missing/empty fixture set is typed `NODATA:no-fixture`; rejected
 * candidates are reported as their typed gate code, never silently dropped. */
struct WebSearchRunResult {
    bool                ok                 = false;
    std::string         code;   /* "OK" | "NODATA:..." | "RED:..." */
    std::vector<WebDoc> docs;
    std::string         ranking_sha256;
    std::vector<std::string> nodata;
    bool                avx2_attested      = false;
    bool                avx2_scalar_parity = false;
};

WebSearchRunResult run_web_search_production(std::string_view query,
                                             const std::vector<WebDoc>& candidates,
                                             size_t max_results = 8);

/* Index one document only when its provenance tuple is complete and its
 * rights class permits ingest.  Quarantine/UnknownQuarantine is metadata-only
 * and returns RED:RIGHTS_UNKNOWN; absent rights is NODATA:rights-unknown. */
RightsIngestGate index_document_with_rights(WeblIndex& index,
                                            uint64_t doc_id,
                                            std::string_view uri,
                                            std::string_view title,
                                            std::string_view text,
                                            const SearchProvenance& provenance,
                                            uint32_t quarantine_mask = QUARANTINE_NONE);

/* Retrieve the persisted provenance tuple for one indexed document; empty
 * repo_uid means absent (NODATA:no-provenance). */
SearchProvenance webl_document_provenance(const WeblIndex& index, uint64_t doc_id);

/* Backend interface. `search` owns the rails, the budget, the injection
 * quarantine and the bounded LRU cache; subclasses only implement `fetch`. */
class WebSearchBackend {
public:
    virtual ~WebSearchBackend() = default;

    const std::string& name() const noexcept { return name_; }

    /* Honest availability. On false, `why` is "NODATA:<reason>". */
    virtual bool available(std::string* why) const = 0;

    SearchResult search(std::string_view query, size_t max_results = 5);

    void allow_host(std::string_view host);
    void set_budget(const SearchBudget& b) noexcept { budget_ = b; }
    const SearchBudget& budget() const noexcept { return budget_; }
    void set_cache_capacity(size_t n) noexcept { cache_capacity_ = n; }
    size_t cache_size() const noexcept { return cache_.size(); }
    uint64_t fetch_calls() const noexcept { return fetch_calls_; }

    const NetRails& rails() const noexcept { return rails_; }
    NetRails& rails() noexcept { return rails_; }

protected:
    struct FetchOutcome {
        bool                ok = false;
        std::vector<WebDoc> docs;
        std::string         nodata;
        uint64_t            bytes = 0;
        uint64_t            elapsed_ms = 0;
    };

    WebSearchBackend(std::string name,
                     std::vector<std::string> allow_hosts,
                     NetTurnBudget rail_budget = {});

    /* Subclass seam: produce candidate documents (or a typed NODATA). Must run
     * every URL through `rails_` before treating it as fetched. */
    virtual FetchOutcome fetch(std::string_view query, size_t max_results) = 0;

    NetRails rails_;

private:
    struct CacheSlot {
        SearchResult result;
        uint64_t     tick = 0;
    };

    std::string cache_key(std::string_view query) const;
    void        cache_store(std::string key, SearchResult result);

    std::string                                   name_;
    SearchBudget                                  budget_;
    size_t                                        cache_capacity_ = 64;
    uint64_t                                      cache_clock_ = 0;
    std::unordered_map<std::string, CacheSlot>     cache_;
    uint64_t                                      fetch_calls_ = 0;
};

/* Offline deterministic fixture backend for tests. */
struct MockDocument {
    std::string title;
    std::string url;
    std::string snippet;
    uint32_t    quarantine_mask = QUARANTINE_NONE;
};

class MockBackend : public WebSearchBackend {
public:
    static std::vector<MockDocument> default_fixtures();

    explicit MockBackend(std::vector<MockDocument> fixtures = default_fixtures(),
                         std::vector<std::string> allow_hosts = {"mock.web.local"});

    bool available(std::string* why) const override;

    const std::vector<MockDocument>& fixtures() const noexcept { return fixtures_; }

protected:
    FetchOutcome fetch(std::string_view query, size_t max_results) override;

private:
    std::vector<MockDocument> fixtures_;
};

/* HTTP backend stub. It is not configured in this slice and never pretends:
 * `available` is false and `search` returns NODATA:backend-not-configured. */
class HttpBackend : public WebSearchBackend {
public:
    explicit HttpBackend(std::string name = "http",
                         std::vector<std::string> allow_hosts = {});
    bool available(std::string* why) const override;

protected:
    FetchOutcome fetch(std::string_view query, size_t max_results) override;
};

/* SubQ search endpoint stub (same typed NODATA contract). */
class SubqBackend : public HttpBackend {
public:
    SubqBackend();
    bool available(std::string* why) const override;
};

/* ============================================================================
 * 3. Capability Lattice (9 Suites) & Clean-Room Satellite Transfer Guard
 * ============================================================================ */

enum class LatticeSuite : uint32_t {
    METROLOGY            = 0,
    HPC_ROOFLINE         = 1,
    ACCURACY_EVAL        = 2,
    ORCHESTRATION_GUARDS = 3,
    KG_REASONING         = 4,
    SERVING_LONGCTX      = 5,
    DATA_DECONTAM        = 6,
    STORAGE_CKPT         = 7,
    BUILD_FUZZ           = 8
};

constexpr uint32_t LATTICE_SUITE_COUNT = 9u;
const char* lattice_suite_name(LatticeSuite suite) noexcept;

enum class RetirementDisposition : uint32_t {
    KEEP              = 0,
    MERGE             = 1,
    PROMOTE_TO_SUITE  = 2,
    QUARANTINE_TRASH  = 3,
    RETAIN_HISTORICAL = 4
};

struct CapabilityInstrument {
    std::string           id;
    LatticeSuite          suite                  = LatticeSuite::METROLOGY;
    std::string           capability_key;
    bool                  v5_wired               = false;
    bool                  two_sided_fixture_pass = false;
    RetirementDisposition disposition            = RetirementDisposition::KEEP;
    std::string           git_lineage_sha;
    bool                  retired                = false;
    /* Foundry manifest metadata (Plan 08 §2 / REQ-08.2-05). */
    std::string           license;
    std::string           provenance_sha256;
    std::string           sandbox_capabilities;
    uint32_t              requested_mask = 0;
    uint32_t              granted_mask   = 0;
};

class CapabilityLattice {
public:
    bool register_instrument(const CapabilityInstrument& inst, std::string& out_reason);
    bool retire_instrument(std::string_view id,
                           RetirementDisposition disp,
                           std::string_view git_lineage_sha,
                           std::string& out_reason);
    std::vector<CapabilityInstrument> list_suite(LatticeSuite suite) const;
    const CapabilityInstrument* find_instrument(std::string_view id) const noexcept;
    bool has_active_instrument(std::string_view id) const noexcept;
    size_t active_count() const noexcept;
    size_t total_count() const noexcept { return instruments_.size(); }

private:
    std::vector<CapabilityInstrument> instruments_;
};

/* Stable names <-> canonical suite enum. Unknown text is refused, never
 * guessed at the first suite. */
bool lattice_suite_from_name(std::string_view name, LatticeSuite* out) noexcept;

/* Production Foundry manifest registered in the CapabilityLattice.  This is
 * the shipped singleton used by `cyber search --registry` and the seal path;
 * registration happens once through the strict register_instrument gate. */
CapabilityLattice& production_foundry_lattice();
std::string lattice_manifest_sha256(const CapabilityInstrument& instrument);

/* Production seal path for one synthesized instrument.  A plugin_id with no
 * active Lattice manifest row is refused with RED:UNREGISTERED_TOOL
 * (CW_FOUNDRY_UNREGISTERED); an amplification request (granted not a subset
 * of requested) is refused with RED:CAPABILITY_AMPLIFY. */
struct FoundrySealRequest {
    std::string plugin_id; /* id, never a path */
    uint32_t    requested_mask = 0;
    uint32_t    granted_mask = 0;
    std::string license;
    std::string provenance_sha256;
};

struct FoundrySealReceipt {
    bool        sealed = false;
    std::string code; /* "OK" | "RED:UNREGISTERED_TOOL" | "RED:CAPABILITY_AMPLIFY" */
    std::string detail;
    std::string manifest_sha256;
    std::string to_json() const;
};

FoundrySealReceipt seal_foundry_instrument(const CapabilityLattice& lattice,
                                           const FoundrySealRequest& request);

/* Production reachability canary for Plan 08.  One deterministic call
 * exercises the shipped CapabilityLattice + seal gate, the production web
 * search helper (rights/provenance ingest + AVX2/scalar ranking), and the
 * offline web_research path.  `code` is "OK" only when all three succeed with
 * SHA-bound evidence; on a non-AVX2 host the AVX2 leg is reported as
 * "NODATA:avx2-not-attested" (never a fabricated pass). */
struct NetSearchProductionCanary {
    bool        ok                      = false;
    std::string code;  /* "OK" | "NODATA:..." | "RED:..." */
    bool        avx2_attested           = false;
    bool        avx2_scalar_parity      = false;
    uint64_t    avx2_intersections      = 0;
    uint64_t    scalar_intersections    = 0;
    uint64_t    ranked_docs             = 0;
    std::string ranking_sha256;
    uint32_t    lattice_active_count    = 0;
    std::string seal_code;
    std::string seal_manifest_sha256;
    std::string seal_receipt_sha256;
    std::string unregistered_seal_code;
    std::string web_offline_code;
    std::string web_brief_sha256;
    std::string to_json() const;
};

NetSearchProductionCanary run_net_search_production_canary();

struct SatelliteTransferRequest {
    std::string satellite_name;
    std::string reference_source;
    std::string clean_room_target;
    std::string clearance_sha64;
    bool        quarantined    = false;
    double      cpb_treatment  = 0.0;
    double      cpb_control    = 0.0;
};

struct SatelliteTransferVerdict {
    bool        approved = false;
    std::string code;     /* "OK" or "CW_CLEANROOM_COPY_40CHAR" / "QUARANTINED" / "INVALID_SHA" / "CPB_KILL" */
    std::string detail;
    size_t      longest_copied_line = 0;
};

SatelliteTransferVerdict check_satellite_transfer(const SatelliteTransferRequest& req);

/* Ledger-aware promotion gate.  The transfer ledger supplies the provenance
 * row (source locator, commit, licence, authorization) and the single rights
 * authority decides usability: locally-owned material promotes without an
 * operator authorization receipt; unknown-rights non-local material stays
 * quarantined. */
SatelliteTransferVerdict check_satellite_transfer_with_ledger(
    const SatelliteTransferRequest& req,
    const cyber::kg::TransferLedger& ledger,
    std::string_view transfer_id,
    std::string_view source_license);

struct TrainingMetricClaim {
    std::string metric_name;
    double      metric_value = 0.0;
    std::string corpus_sha;
    std::string tokenizer_sha;
    uint64_t    step_count   = 0;
    double      wall_time_s  = 0.0;
};

struct ProvenanceVerdict {
    bool        accepted = false;
    std::string code;   /* "OK" or "NODATA:unattributed-claim" */
    std::string detail;
};

ProvenanceVerdict validate_training_claim(const TrainingMetricClaim& claim);

bool is_valid_hex64(std::string_view s) noexcept;

} // namespace cyber::net_search
