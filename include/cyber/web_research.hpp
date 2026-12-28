#pragma once

/*
 * Web research - grounded, cited and honest web evidence for the conductor.
 *
 * The conductor's plans may rest on anything available, including the web.
 * But a plan must never rest on a fabricated citation, so this module is
 * built around three invariants:
 *
 *   - Every passage carries the real URL it came from and a source SHA-256
 *     of the fetched document body.  A passage without a source is dropped.
 *   - Absence is typed.  Offline, HTTP errors, robots refusals, empty pages
 *     and unreadable robots all become "NODATA:<reason>" lines in the brief,
 *     never a silent empty success and never an invented result.
 *   - Determinism.  The brief digest is one SHA-256 over a canonical,
 *     length-prefixed serialization of the ranked passages and the typed
 *     absences.  Identical inputs yield byte-identical briefs.
 *
 * No network call is made by this library: the caller injects a `Fetcher`.
 * No sleep either: a per-domain politeness delay is *returned* as a value in
 * WebBrief::next_request_delay_ms so the caller (which owns the event loop)
 * applies it.  The library itself never blocks.
 *
 * Ranking score (documented, deterministic):
 *
 *   score = 2.0 * matched_must_terms
 *         + 1.0 * (must_terms.empty() ? 0 : matched/total)
 *         + 0.5 * min(question_token_overlap, 8)
 *         + 0.75 * (title contains a must term)
 *         + 0.20 * (url is https)
 *         + 0.10 * (domain has a research-prior TLD: .org/.edu/.gov)
 *         - min(0.50, max(0, passage_len - 240) * 0.002)
 *         - 0.50 * avoid_term_hits
 *
 * Ties break on (url ASC, source_sha ASC) so the order is total.
 */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace cyber::web {

/* One bounded research question.  `must_terms` drive passage extraction,
 * `avoid_terms` only penalize, `project` adds workspace context to the query
 * plan.  `max_results` bounds fetched result pages, `max_passages` bounds the
 * final ranked list. */
struct WebQuery {
    std::string              question;
    std::vector<std::string> must_terms;
    std::vector<std::string> avoid_terms;
    size_t                   max_results  = 8;
    size_t                   max_passages = 24;
    std::string              project;
};

/* Raw HTTP outcome, supplied by the injected fetcher.  `status == 0` means the
 * fetch never happened (offline / transport failure): it is NODATA, not 200.
 *
 * Redirects: the fetcher SHOULD NOT follow them itself.  For a 3xx it returns
 * the `Location` in `location`; this library resolves it and re-runs the whole
 * NetRails gate (https, SSRF, allowlist, exact-host confinement) BEFORE it
 * asks the fetcher for the target.  A fetcher that auto-follows is still
 * defended: `final_url` must name the host that was requested or the body is
 * refused and never ingested. */
struct FetchResult {
    int         status       = 0;
    std::string body;
    std::string content_type;
    std::string final_url;
    uint64_t    elapsed_ms   = 0;
    std::string location;    /* 3xx Location, when the fetcher does not follow */
};

/* The caller owns the socket, the rails, the sandbox and the clock.  This
 * module only shapes the request and judges the response. */
using Fetcher = std::function<FetchResult(const std::string& url,
                                          const std::string& user_agent)>;

/* One cited excerpt.  `source_sha` is the SHA-256 of the fetched document body
 * the passage was cut from; `query` is the planned query that surfaced it. */
struct Passage {
    std::string url;
    std::string title;
    std::string snippet;
    std::string passage;
    std::string query;
    double      score     = 0.0;
    std::string source_sha;
};

/* The compiled web brief.  `nodata` holds typed "NODATA:<reason>" lines;
 * `per_domain` counts ranked passages per host; `next_request_delay_ms` is the
 * politeness delay the caller must apply before its next request per host
 * (a value, never a sleep).  `sha256` is the canonical brief digest. */
struct WebBrief {
    std::vector<Passage>                passages;
    std::vector<std::string>           queries_run;
    std::vector<std::string>           nodata;
    std::map<std::string, size_t>       per_domain;
    std::map<std::string, uint64_t>     next_request_delay_ms;
    std::string                        sha256;
};

/* Knobs.  `search_url_template` must contain "{query}", which is replaced by
 * the percent-encoded query text; the net_search rails expose a search
 * backend interface but no URL builder, so the template is documentation the
 * operator supplies.  `cache_db_path` empty disables the SQLite cache. */
struct WebOptions {
    std::string search_url_template = "https://search.invalid/search?q={query}";
    std::string user_agent          = "cyber-harness-web-research/1.0";
    std::string cache_db_path;
    size_t      max_queries         = 3;
    size_t      max_body_bytes      = 512u * 1024u;
    size_t      max_passages_per_page = 4;
    size_t      passage_window      = 400;
    uint64_t    per_domain_delay_ms = 1000;
    bool        respect_robots      = true;
};

/* Runs the bounded query plan, fetches through `fetcher`, extracts and ranks
 * passages, and returns a deterministic, SHA-bound brief.  A null fetcher,
 * an empty question or an offline fetcher yields a typed NODATA brief. */
WebBrief research(const WebQuery& query, Fetcher fetcher,
                  const WebOptions& options = {});

/* Markdown rendering for the conductor / plan router.  Always includes the
 * brief digest, the queries run, the ranked table and every NODATA line. */
std::string brief_markdown(const WebBrief& brief);

/* ---------------------------------------------------------------------------
 * Net-rails policy overlay and provenance receipts (CW_30_14 / REQ-30-10).
 *
 * WebResearchPolicy is additive: the WebOptions layout is unchanged, so a
 * caller built against the older ABI keeps working.  When `allowed_hosts` is
 * non-empty, every fetch (documents and robots.txt) is gated by the five-point
 * NetRails allowlist before the injected fetcher is called: a host outside the
 * allowlist, a non-HTTP(S) scheme or an SSRF IP literal is a typed NODATA and
 * the transport is never invoked.  An empty allowlist leaves host policy to
 * the caller's fetcher (the pre-existing behaviour), but the scheme and SSRF
 * gates below still apply.
 *
 * Non-negotiable regardless of policy: plaintext http:// is refused for every
 * non-loopback host; loopback host names are SSRF-refused; a redirect is
 * confined to the exact host of the request before its target is fetched; a
 * body over `WebOptions::max_body_bytes` is capped and reported as a typed
 * "NODATA:response-too-large:<url>" (never silently ingested); and every
 * returned body is screened by the U08 airlock before it is cached, parsed or
 * turned into a passage.
 *
 * `fetch_timeout_ms` is the deadline the injected fetcher owns the clock for:
 * a FetchResult whose elapsed_ms exceeds it is a typed "NODATA:timeout:<url>"
 * and its bytes are never ingested.
 * ------------------------------------------------------------------------- */
struct WebResearchPolicy {
    std::vector<std::string> allowed_hosts;
    uint64_t                 fetch_timeout_ms = 30000;
};

/* Provenance receipt for one ingested fetched document.  `claim` is the query
 * text the document supports, `url` the final URL, `fetch_ts_ns` when the
 * transport returned the bytes and `content_sha256` the SHA-256 of the exact
 * bytes accepted by this module (after the body cap).  `truncated` and
 * `original_bytes` make a capped response explicit instead of silent;
 * `disposition` is "accepted" or "quarantined:<U08 reason>". */
struct WebFetchReceipt {
    std::string claim;
    std::string url;
    uint64_t    fetch_ts_ns = 0;
    std::string content_sha256;
    uint64_t    bytes_returned = 0;
    uint64_t    original_bytes = 0;
    bool        truncated = false;
    std::string disposition;
};

/* research() plus the policy overlay and the per-document receipts. */
struct WebResearchReport {
    WebBrief                    brief;
    std::vector<WebFetchReceipt> receipts;
};

WebResearchReport research_ex(const WebQuery& query, Fetcher fetcher,
                              const WebOptions& options = {},
                              const WebResearchPolicy& policy = {});

} // namespace cyber::web
