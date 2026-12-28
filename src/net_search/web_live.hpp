#pragma once

/* ============================================================================
 * Internal live HTTPS transport for the Plan 08 web-search rails.
 * ============================================================================
 *
 * This header is NOT part of the installed public ABI: it lives under src/ and
 * is included by the CLI and by tests through a relative path, so
 * docs/adr/api-baseline.txt is unchanged.  All sockets live in
 * src/net_search/net_rails.cpp - the single audited rail seam - so the
 * CW_UNGUARDED_SOCKET cut-wire has exactly one place to judge.
 *
 * The transport is deliberately policy-first:
 *   - rights/egress default-deny: an empty allowlist refuses every host;
 *   - https only (plaintext http is ETLS before DNS);
 *   - the resolved IP passes the SSRF gate BEFORE connect;
 *   - the query/path passes the request classifier before the wire;
 *   - the fetched body passes the ingest quarantine before it is returned;
 *   - connect / TLS handshake / read / total wall time are all bounded;
 *   - response bytes are capped; an over-cap body is typed NODATA, not cut;
 *   - redirects are confined to the exact host before they are followed;
 *   - each hop produces an HMAC-signed receipt with host, resolved IP, status,
 *     TLS peer certificate SHA-256, bytes, wall time and body SHA-256;
 *   - a bounded LRU cache and a per-host minimum interval bound repeat calls.
 *
 * Test seam: `TestHooks` substitutes the resolver and the wire so every gate
 * can be driven deterministically without touching the network.  Production
 * leaves both hooks empty and uses getaddrinfo + OpenSSL.
 */

#include "cyber/net_search.hpp"
#include "cyber/web_research.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::net_search {

struct LiveFetchOptions {
    /* Rights/egress default-deny: empty means every host is refused. */
    std::vector<std::string> allowed_hosts;
    std::string user_agent            = "cyber-harness-web-research/1.0";
    uint64_t    connect_timeout_ms   = 3000;
    uint64_t    handshake_timeout_ms = 3000;
    uint64_t    read_timeout_ms      = 4000;
    uint64_t    total_timeout_ms     = 8000;
    size_t      max_response_bytes   = 256u * 1024u;
    size_t      max_header_bytes     = 64u * 1024u;
    size_t      max_redirects        = 2;
    /* 0 disables pacing.  When a positive interval is set, either refuse
     * (default) with NODATA:rate-limited or sleep the remainder. */
    uint64_t    per_host_min_interval_ms = 0;
    bool        wait_for_rate_limit     = false;
    size_t      cache_capacity          = 32;
    bool        enforce_content_gate    = true;
    /* Requests/bytes/wall reserved per fetch before the wire runs. */
    NetTurnBudget rail_budget{};
};

struct LiveFetchReceipt {
    uint64_t    seq         = 0;
    uint64_t    ts_ns       = 0;
    std::string url;         /* URL requested for this hop */
    std::string final_url;   /* URL actually connected to / redirect target */
    std::string host;
    std::string resolved_ip;
    int         status      = 0;
    bool        tls_verified = false;
    std::string tls_peer_sha256;
    uint64_t    bytes       = 0;
    uint64_t    elapsed_ms  = 0;
    std::string content_sha256;
    bool        cache_hit   = false;
    /* "OK" or a typed code: "ETLS:...", "EDENY:...", "EDNS:...", "ETCP:...",
     * "EHTTP:...", "EBUDGET:...", "ETIMEOUT:...", "NODATA:...", "REDIRECT". */
    std::string code;
    std::string signature_hmac_sha256;

    /* Canonical signing text; verify recomputes the HMAC over exactly this. */
    std::string canonical() const;
};

/* One wire request: the exact HTTP bytes plus the bounds the wire must obey. */
struct LiveWireRequest {
    std::string host;
    std::string ip;
    uint16_t    port                  = 443;
    std::string request;              /* complete HTTP/1.1 request bytes */
    uint64_t    connect_timeout_ms    = 3000;
    uint64_t    handshake_timeout_ms  = 3000;
    uint64_t    read_timeout_ms       = 4000;
    uint64_t    total_timeout_ms      = 8000;
    size_t      max_header_bytes      = 64u * 1024u;
    size_t      max_body_bytes        = 256u * 1024u;
};

struct LiveWireResponse {
    std::string raw;                 /* HTTP head + (bounded) body */
    bool        tls_verified        = false;
    std::string tls_peer_sha256;
    std::string error;               /* empty = ok, else a typed transport error */
    uint64_t    elapsed_ms         = 0;
};

class LiveHttpsFetcher {
public:
    explicit LiveHttpsFetcher(LiveFetchOptions options);

    LiveHttpsFetcher(const LiveHttpsFetcher&) = delete;
    LiveHttpsFetcher& operator=(const LiveHttpsFetcher&) = delete;

    /* One bounded HTTPS GET through all five rails.  Never throws: a refusal
     * or transport failure is status=0 plus a typed code in the signed
     * receipt. */
    cyber::web::FetchResult fetch(const std::string& url, const std::string& user_agent);

    const std::vector<LiveFetchReceipt>& receipts() const noexcept { return receipts_; }
    bool verify_receipt(const LiveFetchReceipt& receipt) const;

    /* Egress accountability (CW_EGRESS_UNACCOUNTED / CW_UNGUARDED_SOCKET):
     * every observed wire call must be attributable to a signed receipt.  A
     * wire call with no receipt, or a receipt whose HMAC does not verify, is
     * RED:EGRESS_UNACCOUNTED - never a warning.  `observed_wire_calls` is the
     * transport-side count (in production: the rail's own call counter; a raw
     * connect outside the rail has no receipt and is unaccounted). */
    struct EgressReconciliation {
        bool        ok       = false;
        std::string code;  /* "OK" | "RED:EGRESS_UNACCOUNTED" */
        std::string detail;
        uint64_t    receipts = 0;
        uint64_t    observed = 0;
    };
    EgressReconciliation reconcile_egress(uint64_t observed_wire_calls) const;

    /* Deterministic seam for tests.  Production leaves both functions empty. */
    struct TestHooks {
        std::function<std::vector<std::string>(const std::string& host, uint16_t port)> resolve;
        std::function<LiveWireResponse(const LiveWireRequest&)> wire;
    };
    void set_test_hooks(TestHooks hooks) { hooks_ = std::move(hooks); }

private:
    struct CacheEntry {
        int         status = 0;
        std::string content_type;
        std::string body;
        uint64_t    tick = 0;
    };

    void record(const std::string& url, const std::string& final_url,
                const std::string& host, const std::string& resolved_ip,
                int status, bool tls_verified, const std::string& tls_peer_sha256,
                uint64_t bytes, uint64_t elapsed_ms, const std::string& content_sha256,
                bool cache_hit, const std::string& code);
    void cache_store(const std::string& url, int status, std::string content_type,
                     std::string body);

    LiveFetchOptions              options_;
    TestHooks                     hooks_;
    NetRails                      rails_;
    std::string                   signing_key_ = "cyber-net-rails-hmac-v2";
    uint64_t                      seq_         = 0;
    std::vector<LiveFetchReceipt>  receipts_;
    std::map<std::string, CacheEntry> cache_;
    uint64_t                      cache_clock_ = 0;
    std::map<std::string, uint64_t> last_host_ms_;
};

/* ============================================================================
 * Cut-wire judges (INV-08-C and the quarantined-mechanism kill lines).
 * Pure functions: no I/O, no network, no global state, so the test can pin
 * every branch and production has exactly one implementation to call.
 * ============================================================================ */

/* CW_SEARCH_NO_HELDOUT: a search "improvement" is a relevance win only when it
 * is measured on held-out queries and clears a pre-declared minimum detectable
 * effect.  A latency-only win is REJECTED, never OK; zero held-out queries is
 * NODATA:no-relevance-labels, never a zero-metric pass.  A non-positive
 * declared MDE is NODATA:no-declared-mde. */
struct SearchImprovementVerdict {
    bool        ok              = false;
    std::string code; /* OK | REJECTED:no-relevance-win |
                         NODATA:no-relevance-labels | NODATA:no-declared-mde */
    double      ndcg_gain         = 0.0;
    double      declared_mde      = 0.0;
    double      latency_ms_before = 0.0;
    double      latency_ms_after  = 0.0;
    size_t      heldout_queries   = 0;
    std::string to_json() const;
};

SearchImprovementVerdict judge_search_improvement(double latency_ms_before,
                                                  double latency_ms_after,
                                                  double ndcg_before,
                                                  double ndcg_after,
                                                  size_t heldout_queries,
                                                  double declared_mde = 0.02);

/* CW_PLASMA_COMPUTE_OVERCLAIM / CW_TIME_CRYSTAL_OVERCLAIM: a quantum-flavoured
 * mechanism is never a capability on a quantum-speedup claim, and a plasma
 * result without a matched-control win is retired.  `capability` is true only
 * for a classical algorithm with a matched-control win AND independent
 * replication; a time-crystal result is never promoted to a capability. */
struct QuarantineMechanismVerdict {
    bool        ok         = false; /* evidence complete? */
    bool        capability = false; /* may this be called a capability? */
    std::string mechanism;
    std::string code;
    std::string detail;
    std::string to_json() const;
};

QuarantineMechanismVerdict judge_quarantined_mechanism(std::string_view mechanism,
                                                       bool beats_matched_control,
                                                       bool independent_replication,
                                                       bool claims_quantum_speedup);

} // namespace cyber::net_search
