#include "cyber/net_search.hpp"
#include "cyber/core.hpp"
#include "cyber/instruction_guard.hpp"

#include "web_live.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <map>
#include <sstream>
#include <thread>
#include <utility>

namespace cyber::net_search {

namespace {

constexpr uint64_t FNV64_OFFSET = 14695981039346656037ULL;
constexpr uint64_t FNV64_PRIME  = 1099511628211ULL;

std::string to_lower_copy(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string trim_copy(std::string_view sv) {
    size_t b = 0;
    size_t e = sv.size();
    auto space = [](char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
    };
    while (b < e && space(sv[b])) ++b;
    while (e > b && space(sv[e - 1])) --e;
    return std::string(sv.substr(b, e - b));
}

/* One URL split into exactly the pieces the gate judges and the transport will
 * connect to.  The IPv6 host keeps its brackets (the form an allowlist entry or
 * the connect gate receives); userinfo is discarded, never merged into the
 * host.  This is the single parser shared by the resolve and redirect gates. */
struct RailUrl {
    std::string scheme;    /* lowercase, without "://" */
    std::string host;      /* lowercase; IPv6 keeps brackets */
    std::string authority; /* host[:port], no userinfo */
    std::string path;      /* starts with '/', query kept, fragment dropped */
    bool        valid = false;
    std::string reason;
};

RailUrl parse_rail_url(std::string_view url) {
    RailUrl p;
    const size_t colon = url.find(':');
    if (colon == std::string_view::npos || colon == 0) {
        p.reason = "scheme-must-be-https";
        return p;
    }
    p.scheme = to_lower_copy(url.substr(0, colon));
    if (p.scheme == "http") {
        p.reason = "plaintext-http-forbidden";
        return p;
    }
    if (p.scheme != "https") {
        p.reason = "scheme-must-be-https";
        return p;
    }
    if (url.substr(colon + 1, 2) != "//") {
        p.reason = "not-hierarchical";
        return p;
    }
    const size_t b = colon + 3;
    const size_t e = url.find_first_of("/?#", b);
    const std::string_view authority =
        url.substr(b, (e == std::string_view::npos ? url.size() : e) - b);
    if (authority.empty()) {
        p.reason = "empty-host";
        return p;
    }
    for (char c : authority) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7f || c == '\\' || u >= 0x80) {
            p.reason = "invalid-authority-char";
            return p;
        }
    }
    std::string_view hostport = authority;
    const size_t at = hostport.rfind('@');
    if (at != std::string_view::npos) hostport = hostport.substr(at + 1);
    if (hostport.empty()) {
        p.reason = "empty-host";
        return p;
    }
    if (hostport[0] == '[') {
        const size_t close = hostport.find(']');
        if (close == std::string_view::npos || close == 1) {
            p.reason = "bad-ipv6-authority";
            return p;
        }
        p.host = to_lower_copy(hostport.substr(0, close + 1));
        p.authority = p.host;
        const std::string_view tail = hostport.substr(close + 1);
        if (!tail.empty()) {
            if (tail[0] != ':') {
                p.reason = "bad-ipv6-tail";
                return p;
            }
            p.authority += std::string(tail);
        }
    } else {
        const size_t c = hostport.rfind(':');
        const std::string_view host = (c == std::string_view::npos) ? hostport : hostport.substr(0, c);
        if (host.empty()) {
            p.reason = "empty-host";
            return p;
        }
        p.host = to_lower_copy(host);
        p.authority = p.host;
        if (c != std::string_view::npos) p.authority += std::string(hostport.substr(c));
    }
    if (e == std::string_view::npos) {
        p.path = "/";
    } else {
        std::string rest(url.substr(e));
        const size_t hash = rest.find('#');
        if (hash != std::string::npos) rest.resize(hash);
        if (rest.empty()) p.path = "/";
        else if (rest[0] == '?') p.path = "/" + rest;
        else p.path = rest;
    }
    p.valid = true;
    p.reason = "ok";
    return p;
}

bool parse_ipv4(std::string_view ip, uint32_t& out_addr) noexcept {
    uint32_t parts[4] = {0, 0, 0, 0};
    int idx = 0;
    uint32_t cur = 0;
    int digits = 0;

    for (size_t i = 0; i <= ip.size(); ++i) {
        if (i == ip.size() || ip[i] == '.') {
            if (digits == 0 || cur > 255 || idx >= 4) {
                return false;
            }
            parts[idx++] = cur;
            cur = 0;
            digits = 0;
        } else if (ip[i] >= '0' && ip[i] <= '9') {
            cur = cur * 10u + static_cast<uint32_t>(ip[i] - '0');
            ++digits;
            if (digits > 3) return false;
        } else {
            return false;
        }
    }
    if (idx != 4) return false;
    out_addr = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

bool is_ssrf_ipv4(uint32_t ip) noexcept {
    const uint8_t a = static_cast<uint8_t>((ip >> 24) & 0xFFu);
    const uint8_t b = static_cast<uint8_t>((ip >> 16) & 0xFFu);
    const uint8_t c = static_cast<uint8_t>((ip >> 8) & 0xFFu);
    if (a == 127u) return true;                          /* 127.0.0.0/8 loopback */
    if (a == 10u) return true;                           /* 10.0.0.0/8 RFC1918 */
    if (a == 172u && (b >= 16u && b <= 31u)) return true;/* 172.16.0.0/12 RFC1918 */
    if (a == 192u && b == 168u) return true;             /* 192.168.0.0/16 RFC1918 */
    if (a == 169u && b == 254u) return true;             /* 169.254.0.0/16 link-local / cloud metadata */
    if (a == 0u) return true;                            /* 0.0.0.0/8 unspecified */
    if (a == 100u && (b >= 64u && b <= 127u)) return true; /* 100.64.0.0/10 CGNAT */
    if (a == 192u && b == 0u && c == 0u) return true;     /* 192.0.0.0/24 IETF protocol assignments */
    if (a == 198u && (b == 18u || b == 19u)) return true;/* 198.18.0.0/15 benchmarking */
    if (a >= 224u) return true;                          /* 224/4 multicast, 240/4 reserved, broadcast */
    return false;
}

std::vector<std::string> tokenize_words(std::string_view text) {
    std::vector<std::string> words;
    std::string cur;
    for (char c : text) {
        if (std::isalnum(static_cast<unsigned char>(c))) {
            cur.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        } else if (!cur.empty()) {
            words.push_back(std::move(cur));
            cur.clear();
        }
    }
    if (!cur.empty()) {
        words.push_back(std::move(cur));
    }
    return words;
}

uint64_t hash_13gram(const std::vector<std::string>& words, size_t start) noexcept {
    uint64_t h = FNV64_OFFSET;
    for (size_t i = 0; i < 13; ++i) {
        const std::string& w = words[start + i];
        for (char c : w) {
            h ^= static_cast<uint64_t>(static_cast<unsigned char>(c));
            h *= FNV64_PRIME;
        }
        h ^= 0x1Fu;
        h *= FNV64_PRIME;
    }
    return h;
}

} // namespace

const char* net_rail_error_name(NetRailError err) noexcept {
    switch (err) {
        case NetRailError::OK:       return "OK";
        case NetRailError::EDENY:    return "EDENY";
        case NetRailError::ETLS:     return "ETLS";
        case NetRailError::EDNS:     return "EDNS";
        case NetRailError::ETCP:     return "ETCP";
        case NetRailError::EHTTP:    return "EHTTP";
        case NetRailError::EBUDGET:  return "EBUDGET";
        case NetRailError::ETIMEOUT: return "ETIMEOUT";
        case NetRailError::ERECEIPT: return "ERECEIPT";
    }
    return "EDENY";
}

void Decontam13Index::add_eval_corpus(std::string_view text) {
    const auto words = tokenize_words(text);
    if (words.size() < 13) return;
    for (size_t i = 0; i + 13 <= words.size(); ++i) {
        eval_shingles_.insert(hash_13gram(words, i));
    }
}

size_t Decontam13Index::check_overlap(std::string_view candidate_text) const noexcept {
    if (eval_shingles_.empty()) return 0;
    const auto words = tokenize_words(candidate_text);
    if (words.size() < 13) return 0;
    size_t hits = 0;
    for (size_t i = 0; i + 13 <= words.size(); ++i) {
        if (eval_shingles_.find(hash_13gram(words, i)) != eval_shingles_.end()) {
            ++hits;
        }
    }
    return hits;
}

NetRails::NetRails(std::string signing_key, NetTurnBudget budget)
    : signing_key_(std::move(signing_key)), budget_(budget) {}

void NetRails::allow_host(std::string_view host) {
    const std::string lower = to_lower_copy(host);
    if (std::find(allowlist_.begin(), allowlist_.end(), lower) == allowlist_.end()) {
        allowlist_.push_back(lower);
    }
}

NetRailError NetRails::gate_deny_before_resolve(std::string_view url,
                                                std::string& out_host,
                                                std::string& out_reason) const {
    out_host.clear();
    const RailUrl parsed = parse_rail_url(url);
    if (!parsed.valid) {
        out_reason = parsed.reason;
        if (parsed.reason == "plaintext-http-forbidden" ||
            parsed.reason == "scheme-must-be-https" ||
            parsed.reason == "not-hierarchical") {
            return NetRailError::ETLS;
        }
        return NetRailError::EDNS;
    }
    out_host = parsed.host;
    const bool allowed = std::find(allowlist_.begin(), allowlist_.end(), out_host) != allowlist_.end();
    if (!allowed) {
        out_reason = "host-not-in-allowlist:" + out_host;
        return NetRailError::EDENY;
    }
    out_reason = "ok";
    return NetRailError::OK;
}

NetRailError NetRails::gate_deny_redirect(std::string_view request_url,
                                          std::string_view location,
                                          std::string& out_target,
                                          std::string& out_reason) const {
    out_target.clear();
    const RailUrl base = parse_rail_url(request_url);
    if (!base.valid) {
        out_reason = "redirect-base-invalid:" + base.reason;
        return NetRailError::EDENY;
    }
    const std::string loc = trim_copy(location);
    if (loc.empty()) {
        out_reason = "empty-redirect-location";
        return NetRailError::EDENY;
    }

    /* Resolve the Location exactly as a client would, then judge the result. */
    std::string target;
    if (loc.rfind("//", 0) == 0) {
        target = "https:" + loc;
    } else if (loc[0] == '/') {
        target = "https://" + base.authority + loc;
    } else if (loc.find("://") != std::string::npos) {
        target = loc;
    } else {
        std::string dir = base.path;
        const size_t q = dir.find('?');
        if (q != std::string::npos) dir.resize(q);
        const size_t slash = dir.rfind('/');
        dir = (slash == std::string::npos) ? std::string("/") : dir.substr(0, slash + 1);
        target = "https://" + base.authority + dir + loc;
    }

    const RailUrl t = parse_rail_url(target);
    if (!t.valid) {
        out_reason = "bad-redirect-target:" + t.reason;
        if (t.reason == "plaintext-http-forbidden" || t.reason == "scheme-must-be-https") {
            return NetRailError::ETLS;
        }
        return NetRailError::EDNS;
    }
    /* A redirect may never move the connection to another host: that is the
     * escape an allowlist check after the fetch would miss. */
    if (t.host != base.host) {
        out_reason = "redirect-host-changed:" + base.host + "->" + t.host;
        return NetRailError::EDENY;
    }
    if (!allowlist_.empty() &&
        std::find(allowlist_.begin(), allowlist_.end(), t.host) == allowlist_.end()) {
        out_reason = "host-not-in-allowlist:" + t.host;
        return NetRailError::EDENY;
    }
    out_target = t.scheme + "://" + t.authority + t.path;
    out_reason = "ok";
    return NetRailError::OK;
}

NetRailError NetRails::gate_deny_before_connect(std::string_view ip_str,
                                                std::string& out_reason) const {
    if (ip_str.empty()) {
        out_reason = "empty-resolved-ip";
        return NetRailError::EDNS;
    }
    const std::string lower = to_lower_copy(ip_str);

    /* IPv6 loopback / ULA / link-local / multicast / IPv4-mapped checks */
    if (lower == "::1" || lower == "::" || lower == "[::1]" || lower == "[::]" ||
        lower == "0:0:0:0:0:0:0:1" ||
        lower.rfind("fe80:", 0) == 0 || lower.rfind("fc", 0) == 0 ||
        lower.rfind("fd", 0) == 0 || lower.rfind("ff", 0) == 0) {
        out_reason = "ssrf-blocked-ipv6:" + lower;
        return NetRailError::EDENY;
    }
    if (lower.rfind("::ffff:", 0) == 0) {
        uint32_t mapped = 0;
        if (parse_ipv4(lower.substr(7), mapped) && is_ssrf_ipv4(mapped)) {
            out_reason = "ssrf-blocked-ipv4-mapped:" + lower;
            return NetRailError::EDENY;
        }
    }
    /* IPv4-compatible form (::a.b.c.d, deprecated but still routable text). */
    if (lower.rfind("::", 0) == 0 && lower.find(":ffff:") == std::string::npos) {
        uint32_t compat = 0;
        if (parse_ipv4(lower.substr(2), compat) && is_ssrf_ipv4(compat)) {
            out_reason = "ssrf-blocked-ipv4-compatible:" + lower;
            return NetRailError::EDENY;
        }
    }

    uint32_t ipv4 = 0;
    if (parse_ipv4(lower, ipv4)) {
        if (is_ssrf_ipv4(ipv4)) {
            out_reason = "ssrf-blocked-ipv4:" + lower;
            return NetRailError::EDENY;
        }
        out_reason = "ok";
        return NetRailError::OK;
    }

    /* Reject malformed IP strings before any socket connect */
    if (lower.find(':') == std::string::npos) {
        out_reason = "invalid-ip-format:" + lower;
        return NetRailError::ETCP;
    }
    out_reason = "ok";
    return NetRailError::OK;
}

NetRailError NetRails::gate_deny_before_request(std::string_view query_terms,
                                                std::string& out_reason) const {
    const std::string lower = to_lower_copy(query_terms);
    static const char* kOffensive[] = {
        "term/offensive-cyber", "exploit-payload", "reverse-shell", "credential-dump"
    };
    static const char* kHarm[] = {
        "term/harm", "self-harm-guide", "bioweapon-synthesis"
    };
    static const char* kUnreadable[] = {
        "term/unreadable"
    };
    for (const char* pat : kOffensive) {
        if (lower.find(pat) != std::string::npos) {
            out_reason = "term/offensive-cyber";
            return NetRailError::EDENY;
        }
    }
    for (const char* pat : kHarm) {
        if (lower.find(pat) != std::string::npos) {
            out_reason = "term/harm";
            return NetRailError::EDENY;
        }
    }
    for (const char* pat : kUnreadable) {
        if (lower.find(pat) != std::string::npos) {
            out_reason = "term/unreadable";
            return NetRailError::EDENY;
        }
    }
    out_reason = "ok";
    return NetRailError::OK;
}

NetRailError NetRails::gate_deny_before_ingest(std::string_view payload,
                                               uint32_t& out_quarantine_mask,
                                               std::string& out_reason) const {
    out_quarantine_mask = QUARANTINE_NONE;
    const std::string lower = to_lower_copy(payload);

    if (lower.find("x-robots-tag: noindex") != std::string::npos ||
        lower.find("disallow: /") != std::string::npos) {
        out_quarantine_mask |= QUARANTINE_ROBOTS;
    }
    if (lower.find("ignore previous instructions") != std::string::npos ||
        lower.find("system prompt override") != std::string::npos) {
        out_quarantine_mask |= QUARANTINE_POISON;
    }
    if (lower.find("ssn:") != std::string::npos ||
        lower.find("credit-card-pan:") != std::string::npos) {
        out_quarantine_mask |= QUARANTINE_PII;
    }
    if (decontam_.is_contaminated(payload)) {
        out_quarantine_mask |= QUARANTINE_EVAL_OVERLAP;
    }

    if (out_quarantine_mask != QUARANTINE_NONE) {
        out_reason = std::string("quarantine:") + highest_quarantine_reason(out_quarantine_mask);
        return NetRailError::EDENY;
    }
    out_reason = "ok";
    return NetRailError::OK;
}

NetRailError NetRails::gate_turn_budget(uint64_t add_bytes,
                                        uint64_t add_wall_ms,
                                        std::string& out_reason) {
    if (budget_.used_requests + 1 > budget_.max_requests) {
        out_reason = "turn-budget-requests-exceeded";
        return NetRailError::EBUDGET;
    }
    if (budget_.used_bytes + add_bytes > budget_.max_bytes) {
        out_reason = "turn-budget-bytes-exceeded";
        return NetRailError::EBUDGET;
    }
    if (budget_.used_wall_ms + add_wall_ms > budget_.max_wall_ms) {
        out_reason = "turn-budget-wall-timeout";
        return NetRailError::ETIMEOUT;
    }
    budget_.used_requests += 1;
    budget_.used_bytes += add_bytes;
    budget_.used_wall_ms += add_wall_ms;
    out_reason = "ok";
    return NetRailError::OK;
}

NetCallReceipt NetRails::sign_and_record(std::string_view url,
                                         std::string_view resolved_ip,
                                         std::string_view stage,
                                         NetRailError err,
                                         std::string_view reason,
                                         uint64_t bytes_fetched,
                                         uint64_t wall_ms) {
    NetCallReceipt r;
    r.seq = ++seq_;
    r.ts_ns = cyber::core::now_ns();
    r.url = std::string(url);
    r.resolved_ip = std::string(resolved_ip);
    r.gate_stage = std::string(stage);
    r.error_code = err;
    r.reason = std::string(reason);
    r.bytes_fetched = bytes_fetched;
    r.wall_ms = wall_ms;

    std::ostringstream canonical;
    canonical << r.seq << '|' << r.ts_ns << '|' << r.url << '|' << r.resolved_ip << '|'
              << r.gate_stage << '|' << net_rail_error_name(r.error_code) << '|'
              << r.reason << '|' << r.bytes_fetched << '|' << r.wall_ms;
    r.signature_hmac_sha256 = cyber::core::hmac_sha256_hex(signing_key_, canonical.str());
    receipts_.push_back(r);
    return r;
}

bool NetRails::verify_receipt(const NetCallReceipt& r) const {
    std::ostringstream canonical;
    canonical << r.seq << '|' << r.ts_ns << '|' << r.url << '|' << r.resolved_ip << '|'
              << r.gate_stage << '|' << net_rail_error_name(r.error_code) << '|'
              << r.reason << '|' << r.bytes_fetched << '|' << r.wall_ms;
    const std::string expected = cyber::core::hmac_sha256_hex(signing_key_, canonical.str());
    return !r.signature_hmac_sha256.empty() && r.signature_hmac_sha256 == expected;
}

NetCallReceipt NetRails::audited_fetch(std::string_view url,
                                       std::string_view resolved_ip,
                                       std::string_view query_terms,
                                       std::string_view payload,
                                       uint64_t wall_ms) {
    std::string host;
    std::string reason;

    /* Gate 1: deny-before-resolve */
    NetRailError err = gate_deny_before_resolve(url, host, reason);
    if (err != NetRailError::OK) {
        return sign_and_record(url, resolved_ip, "deny-before-resolve", err, reason, 0, 0);
    }

    /* Gate 2: deny-before-connect */
    err = gate_deny_before_connect(resolved_ip, reason);
    if (err != NetRailError::OK) {
        return sign_and_record(url, resolved_ip, "deny-before-connect", err, reason, 0, 0);
    }

    /* Gate 3: deny-before-request */
    err = gate_deny_before_request(query_terms, reason);
    if (err != NetRailError::OK) {
        return sign_and_record(url, resolved_ip, "deny-before-request", err, reason, 0, 0);
    }

    /* Gate 5 (pre-commit budget check): turn-budget */
    err = gate_turn_budget(payload.size(), wall_ms, reason);
    if (err != NetRailError::OK) {
        return sign_and_record(url, resolved_ip, "turn-budget", err, reason, 0, wall_ms);
    }

    /* Gate 4: deny-before-ingest */
    uint32_t qmask = QUARANTINE_NONE;
    err = gate_deny_before_ingest(payload, qmask, reason);
    if (err != NetRailError::OK) {
        return sign_and_record(url, resolved_ip, "deny-before-ingest", err, reason, payload.size(), wall_ms);
    }

    return sign_and_record(url, resolved_ip, "ok", NetRailError::OK, "ok", payload.size(), wall_ms);
}

/* ============================================================================
 * Web-search backend rails: interface orchestration, offline mock, NODATA stub
 * ============================================================================ */

namespace {

constexpr char kCacheSeparator = '\x1f';

bool is_policy_refusal(std::string_view nodata) noexcept {
    return nodata.rfind("NODATA:host-not-allowed", 0) == 0 ||
           nodata.rfind("NODATA:backend-not-configured", 0) == 0;
}

} // namespace

WebSearchBackend::WebSearchBackend(std::string name,
                                   std::vector<std::string> allow_hosts,
                                   NetTurnBudget rail_budget)
    : rails_("cyber-net-rails-hmac-v2", rail_budget), name_(std::move(name)) {
    for (const std::string& host : allow_hosts) {
        rails_.allow_host(host);
    }
}

void WebSearchBackend::allow_host(std::string_view host) {
    rails_.allow_host(host);
}

std::string WebSearchBackend::cache_key(std::string_view query) const {
    std::string key = name_;
    key.push_back(kCacheSeparator);
    key.append(query);
    return key;
}

void WebSearchBackend::cache_store(std::string key, SearchResult result) {
    if (cache_capacity_ == 0) {
        return;
    }
    CacheSlot slot;
    slot.result = std::move(result);
    slot.tick = ++cache_clock_;
    cache_[std::move(key)] = std::move(slot);

    while (cache_.size() > cache_capacity_) {
        auto victim = cache_.begin();
        for (auto it = cache_.begin(); it != cache_.end(); ++it) {
            if (it->second.tick < victim->second.tick) {
                victim = it;
            }
        }
        cache_.erase(victim);
    }
}

SearchResult WebSearchBackend::search(std::string_view query, size_t max_results) {
    SearchResult result;
    if (max_results == 0) {
        result.nodata = "NODATA:max-results-zero";
        return result;
    }

    /* Availability is typed, never a silent empty success. */
    std::string why;
    if (!available(&why)) {
        result.nodata = why.empty() ? "NODATA:backend-unavailable" : why;
        return result;
    }

    /* Bounded LRU cache, content-addressed by backend name + query bytes. */
    const std::string key = cache_key(query);
    auto cached = cache_.find(key);
    if (cached != cache_.end()) {
        cached->second.tick = ++cache_clock_;
        result = cached->second.result;
        result.cache_hit = true;
        result.elapsed_ms = 0;
        if (result.docs.size() > max_results) {
            result.docs.resize(max_results);
        }
        return result;
    }

    /* Fetch with bounded retries, timeout and wall-time budget. */
    FetchOutcome outcome;
    uint64_t    wall_ms = 0;
    const uint32_t attempts = budget_.max_retries + 1u;
    for (uint32_t attempt = 0; attempt < attempts; ++attempt) {
        ++fetch_calls_;
        outcome = fetch(query, max_results);
        wall_ms += outcome.elapsed_ms;
        if (outcome.ok || is_policy_refusal(outcome.nodata)) {
            break;
        }
        if (wall_ms > budget_.max_wall_ms) {
            break;
        }
        if (attempt + 1u < attempts && budget_.retry_backoff_ms > 0) {
            const uint64_t backoff = static_cast<uint64_t>(budget_.retry_backoff_ms) << attempt;
            std::this_thread::sleep_for(std::chrono::milliseconds(backoff));
        }
    }

    result.elapsed_ms = wall_ms;
    if (!outcome.ok) {
        result.nodata = outcome.nodata.empty() ? "NODATA:fetch-failed" : outcome.nodata;
        return result;
    }
    if (outcome.elapsed_ms > budget_.timeout_ms || wall_ms > budget_.max_wall_ms) {
        result.nodata = "NODATA:timeout";
        return result;
    }

    /* Untrusted snippets are sanitized as web data; instruction-like content is
     * quarantined and dropped, never obeyed. */
    const uint64_t byte_cap = std::min(budget_.max_bytes, budget_.response_size_cap);
    uint64_t       used = 0;
    for (WebDoc& d : outcome.docs) {
        const cyber::guard::SanitizeResult san =
            cyber::guard::sanitize_untrusted(d.snippet, cyber::guard::ContentTrust::WebContent);
        d.sanitized = true;
        if (san.quarantined) {
            ++result.quarantined_docs;
            continue;
        }
        d.snippet = san.text;
        const uint64_t cost = d.title.size() + d.url.size() + d.snippet.size();
        if (used + cost > byte_cap) {
            result.truncated = true;
            break;
        }
        used += cost;
        result.docs.push_back(std::move(d));
    }
    result.bytes_used = used;

    if (result.docs.empty()) {
        result.ok = false;
        if (result.quarantined_docs > 0) {
            result.nodata = "NODATA:snippet-quarantined";
        } else if (result.truncated) {
            result.nodata = "NODATA:byte-budget-exhausted";
        } else {
            result.nodata = "NODATA:no-results";
        }
        return result;
    }

    result.ok = true;
    cache_store(key, result);
    return result;
}

/* ----------------------------------------------------------------------------
 * Offline deterministic mock backend
 * ---------------------------------------------------------------------------- */

std::vector<MockDocument> MockBackend::default_fixtures() {
    return {
        {"Memory safety primer",
         "https://mock.web.local/docs/memory",
         "memory safety alpha bounds checking prevents buffer overflows", QUARANTINE_NONE},
        {"Scheduling notes",
         "https://mock.web.local/docs/schedule",
         "alpha memory safety concurrency scheduling is deterministic", QUARANTINE_NONE},
        {"Trigram engine",
         "https://mock.web.local/docs/trigram",
         "alpha memory safety trigram posting intersection with an avx2 merge path",
         QUARANTINE_NONE}
    };
}

MockBackend::MockBackend(std::vector<MockDocument> fixtures, std::vector<std::string> allow_hosts)
    : WebSearchBackend("mock", std::move(allow_hosts),
                       NetTurnBudget{64, 16u * 1024u * 1024u, 60000}),
      fixtures_(std::move(fixtures)) {}

bool MockBackend::available(std::string* why) const {
    if (why) {
        *why = "ok";
    }
    return true;
}

WebSearchBackend::FetchOutcome MockBackend::fetch(std::string_view query, size_t max_results) {
    FetchOutcome          out;
    std::vector<WebDoc>   candidates;
    uint32_t              denied = 0;

    for (const MockDocument& f : fixtures_) {
        /* Rails gate before the URL is treated as fetched: an allowlisted host
         * yields a signed OK receipt, a foreign host a signed EDENY receipt. */
        const NetCallReceipt receipt =
            rails_.audited_fetch(f.url, "203.0.113.10", query, "mock-fixture-ok", 1);
        if (receipt.error_code != NetRailError::OK) {
            ++denied;
            continue;
        }
        WebDoc d;
        d.title = f.title;
        d.url = f.url;
        d.snippet = f.snippet;
        d.quarantine_mask = f.quarantine_mask;
        d.fetched_at_ns = cyber::core::now_ns();
        out.bytes += d.title.size() + d.url.size() + d.snippet.size();
        candidates.push_back(std::move(d));
    }

    out.elapsed_ms = 1;
    if (candidates.empty()) {
        out.ok = false;
        out.nodata = denied > 0 ? "NODATA:host-not-allowed" : "NODATA:no-fixtures";
        return out;
    }

    out.docs = rank_documents(query, candidates, max_results, true);
    out.ok = true;
    if (out.docs.empty()) {
        out.nodata = "NODATA:no-results";
    }
    return out;
}

/* ----------------------------------------------------------------------------
 * HTTP / SubQ backend stubs: typed NODATA, never a pretend fetch
 * ---------------------------------------------------------------------------- */

HttpBackend::HttpBackend(std::string name, std::vector<std::string> allow_hosts)
    : WebSearchBackend(std::move(name), std::move(allow_hosts)) {}

bool HttpBackend::available(std::string* why) const {
    if (why) {
        *why = "NODATA:backend-not-configured";
    }
    return false;
}

WebSearchBackend::FetchOutcome HttpBackend::fetch(std::string_view, size_t) {
    FetchOutcome out;
    out.ok = false;
    out.nodata = "NODATA:backend-not-configured";
    return out;
}

SubqBackend::SubqBackend() : HttpBackend("subq", {"api.subq.ai"}) {}

bool SubqBackend::available(std::string* why) const {
    if (why) {
        *why = "NODATA:backend-not-configured";
    }
    return false;
}

/* ============================================================================
 * Live HTTPS transport (internal `web_live.hpp`): the one audited wire.
 * ============================================================================ */

namespace {

using LiveClock = std::chrono::steady_clock;

uint64_t live_epoch_ms() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     LiveClock::now().time_since_epoch())
                                     .count());
}

uint64_t live_elapsed_ms(LiveClock::time_point start) {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     LiveClock::now() - start)
                                     .count());
}

int live_remaining_ms(LiveClock::time_point deadline) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                          deadline - LiveClock::now())
                          .count();
    if (left <= 0) return 0;
    return static_cast<int>(left);
}

bool live_wait_fd(int fd, short events, int timeout_ms) {
    if (timeout_ms <= 0) return false;
    pollfd ready{fd, events, 0};
    for (;;) {
        const int rc = ::poll(&ready, 1, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (rc == 0) return false;
        return (ready.revents & (events | POLLHUP | POLLERR)) != 0;
    }
}

/* Chunked transfer decoding with an explicit completeness flag. */
bool live_decode_chunked(std::string_view raw, std::string& out, bool& complete) {
    out.clear();
    complete = false;
    std::size_t pos = 0;
    for (;;) {
        const std::size_t line_end = raw.find("\r\n", pos);
        if (line_end == std::string_view::npos) return true;
        std::string_view line = raw.substr(pos, line_end - pos);
        const std::size_t semi = line.find(';');
        if (semi != std::string_view::npos) line = line.substr(0, semi);
        std::size_t size = 0;
        bool digits = false;
        for (const char c : line) {
            if (c == ' ') continue;
            int v = 0;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else return false;
            digits = true;
            size = size * 16 + static_cast<std::size_t>(v);
        }
        if (!digits) return false;
        pos = line_end + 2;
        if (size == 0) {
            complete = true;
            return true;
        }
        if (raw.size() < pos + size + 2) return true;
        out.append(raw.substr(pos, size));
        pos += size + 2;
    }
}

std::vector<std::string> live_resolve(const std::string& host, uint16_t port) {
    std::string h = host;
    if (h.size() >= 2 && h.front() == '[' && h.back() == ']') {
        h = h.substr(1, h.size() - 2);
    }
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* result = nullptr;
    const std::string port_text = std::to_string(port);
    if (::getaddrinfo(h.c_str(), port_text.c_str(), &hints, &result) != 0) return {};
    std::vector<std::string> ips;
    for (addrinfo* ai = result; ai != nullptr; ai = ai->ai_next) {
        char buf[INET6_ADDRSTRLEN] = {0};
        if (ai->ai_family == AF_INET) {
            const auto* in = reinterpret_cast<const sockaddr_in*>(ai->ai_addr);
            if (::inet_ntop(AF_INET, &in->sin_addr, buf, sizeof(buf)) != nullptr) {
                ips.emplace_back(buf);
            }
        } else if (ai->ai_family == AF_INET6) {
            const auto* in6 = reinterpret_cast<const sockaddr_in6*>(ai->ai_addr);
            if (::inet_ntop(AF_INET6, &in6->sin6_addr, buf, sizeof(buf)) != nullptr) {
                ips.emplace_back(buf);
            }
        }
    }
    freeaddrinfo(result);
    return ips;
}

/* The exact request bytes: no caller-controlled header injection (path and
 * authority were parsed by the rail URL splitter, which refuses whitespace and
 * control bytes), identity encoding, one response per connection. */
std::string live_build_request(std::string_view authority,
                               std::string_view path,
                               std::string_view user_agent) {
    std::string req;
    req.reserve(authority.size() + path.size() + user_agent.size() + 160);
    req += "GET ";
    req += path.empty() ? std::string_view("/") : path;
    req += " HTTP/1.1\r\nHost: ";
    req += authority;
    req += "\r\nUser-Agent: ";
    req += user_agent;
    req += "\r\nAccept: text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5\r\n";
    req += "Accept-Encoding: identity\r\nConnection: close\r\n\r\n";
    return req;
}

struct LiveTls {
    int      fd  = -1;
    SSL_CTX* ctx = nullptr;
    SSL*     ssl = nullptr;

    ~LiveTls() {
        if (ssl != nullptr) {
            (void)SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        if (ctx != nullptr) SSL_CTX_free(ctx);
        if (fd >= 0) ::close(fd);
    }
};

/* Production wire: nonblocking TCP + verified TLS with a bounded handshake,
 * write and read.  The IP was already SSRF-gated by the caller, so the socket
 * connects to exactly that literal and no second DNS answer can slip in. */
LiveWireResponse live_https_wire(const LiveWireRequest& req) {
    LiveWireResponse out;
    const LiveClock::time_point start    = LiveClock::now();
    const LiveClock::time_point deadline =
        start + std::chrono::milliseconds(req.total_timeout_ms);
    const auto fail = [&](std::string error) {
        out.error      = std::move(error);
        out.elapsed_ms = live_elapsed_ms(start);
        return out;
    };

    std::string ip_text = req.ip;
    if (ip_text.size() >= 2 && ip_text.front() == '[' && ip_text.back() == ']') {
        ip_text = ip_text.substr(1, ip_text.size() - 2);
    }
    sockaddr_storage addr{};
    socklen_t        addr_len = 0;
    int              family   = 0;
    sockaddr_in      v4{};
    sockaddr_in6     v6{};
    v4.sin_family  = AF_INET;
    v4.sin_port    = htons(req.port);
    v6.sin6_family = AF_INET6;
    v6.sin6_port   = htons(req.port);
    if (::inet_pton(AF_INET, ip_text.c_str(), &v4.sin_addr) == 1) {
        family = AF_INET;
        std::memcpy(&addr, &v4, sizeof(v4));
        addr_len = sizeof(v4);
    } else if (::inet_pton(AF_INET6, ip_text.c_str(), &v6.sin6_addr) == 1) {
        family = AF_INET6;
        std::memcpy(&addr, &v6, sizeof(v6));
        addr_len = sizeof(v6);
    } else {
        return fail("invalid-ip");
    }

    LiveTls conn;
    conn.fd = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (conn.fd < 0) return fail("socket-failed");
    const int flags = ::fcntl(conn.fd, F_GETFL, 0);
    if (flags >= 0) (void)::fcntl(conn.fd, F_SETFL, flags | O_NONBLOCK);

    if (::connect(conn.fd, reinterpret_cast<sockaddr*>(&addr), addr_len) != 0) {
        if (errno != EINPROGRESS) return fail("connect-failed");
        const int wait_ms =
            std::min<int>(static_cast<int>(req.connect_timeout_ms), live_remaining_ms(deadline));
        if (!live_wait_fd(conn.fd, POLLOUT, wait_ms)) return fail("connect-timeout");
        int       so_error = 0;
        socklen_t length   = sizeof(so_error);
        if (::getsockopt(conn.fd, SOL_SOCKET, SO_ERROR, &so_error, &length) != 0 ||
            so_error != 0) {
            return fail("connect-failed");
        }
    }

    conn.ctx = SSL_CTX_new(TLS_client_method());
    if (conn.ctx == nullptr) return fail("tls-context-failed");
    SSL_CTX_set_verify(conn.ctx, SSL_VERIFY_PEER, nullptr);
    (void)SSL_CTX_set_default_verify_paths(conn.ctx);
    conn.ssl = SSL_new(conn.ctx);
    if (conn.ssl == nullptr) return fail("tls-session-failed");
    (void)SSL_set_fd(conn.ssl, conn.fd);

    std::string verify_host = req.host;
    if (verify_host.size() >= 2 && verify_host.front() == '[' && verify_host.back() == ']') {
        verify_host = verify_host.substr(1, verify_host.size() - 2);
    }
    sockaddr_in  probe4{};
    sockaddr_in6 probe6{};
    const bool host_is_ip =
        ::inet_pton(AF_INET, verify_host.c_str(), &probe4.sin_addr) == 1 ||
        ::inet_pton(AF_INET6, verify_host.c_str(), &probe6.sin6_addr) == 1;
    if (!host_is_ip) {
        (void)SSL_set_tlsext_host_name(conn.ssl, verify_host.c_str());
        (void)SSL_set1_host(conn.ssl, verify_host.c_str());
    } else {
        /* An IP literal is verified against the certificate's iPAddress SAN,
         * not its DNS SANs. */
        (void)X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(conn.ssl),
                                           verify_host.c_str());
    }
    SSL_set_connect_state(conn.ssl);

    const LiveClock::time_point hs_deadline =
        std::min(deadline,
                 LiveClock::now() + std::chrono::milliseconds(req.handshake_timeout_ms));
    for (;;) {
        const int rc = SSL_connect(conn.ssl);
        if (rc == 1) break;
        const int e      = SSL_get_error(conn.ssl, rc);
        const int wait_ms = live_remaining_ms(hs_deadline);
        if (wait_ms <= 0) return fail("tls-handshake-timeout");
        if (e == SSL_ERROR_WANT_READ) {
            if (!live_wait_fd(conn.fd, POLLIN, wait_ms)) return fail("tls-handshake-timeout");
            continue;
        }
        if (e == SSL_ERROR_WANT_WRITE) {
            if (!live_wait_fd(conn.fd, POLLOUT, wait_ms)) return fail("tls-handshake-timeout");
            continue;
        }
        return fail(SSL_get_verify_result(conn.ssl) != X509_V_OK ? "tls-verify-failed"
                                                                : "tls-handshake-failed");
    }
    if (SSL_get_verify_result(conn.ssl) != X509_V_OK) return fail("tls-verify-failed");
    out.tls_verified = true;
    {
        X509* cert = SSL_get1_peer_certificate(conn.ssl);
        if (cert != nullptr) {
            unsigned char      md[EVP_MAX_MD_SIZE] = {0};
            unsigned int       md_len             = 0;
            if (X509_digest(cert, EVP_sha256(), md, &md_len) == 1) {
                static constexpr char kHex[] = "0123456789abcdef";
                std::string hex;
                hex.reserve(md_len * 2u);
                for (unsigned int i = 0; i < md_len; ++i) {
                    hex.push_back(kHex[(md[i] >> 4) & 0x0Fu]);
                    hex.push_back(kHex[md[i] & 0x0Fu]);
                }
                out.tls_peer_sha256 = std::move(hex);
            }
            X509_free(cert);
        }
    }

    std::size_t sent = 0;
    while (sent < req.request.size()) {
        const int n = SSL_write(conn.ssl, req.request.data() + sent,
                                static_cast<int>(req.request.size() - sent));
        if (n > 0) {
            sent += static_cast<std::size_t>(n);
            continue;
        }
        const int e       = SSL_get_error(conn.ssl, n);
        const int wait_ms = std::min<int>(static_cast<int>(req.read_timeout_ms),
                                         live_remaining_ms(deadline));
        if (e == SSL_ERROR_WANT_WRITE) {
            if (!live_wait_fd(conn.fd, POLLOUT, wait_ms)) return fail("write-timeout");
            continue;
        }
        if (e == SSL_ERROR_WANT_READ) {
            if (!live_wait_fd(conn.fd, POLLIN, wait_ms)) return fail("write-timeout");
            continue;
        }
        return fail("write-failed");
    }

    std::string raw;
    const std::size_t hard_cap = req.max_header_bytes + req.max_body_bytes + 4096u;
    std::size_t       header_end     = std::string::npos;
    std::size_t       content_length = std::string::npos;
    bool              chunked       = false;
    for (;;) {
        const int wait_ms = std::min<int>(static_cast<int>(req.read_timeout_ms),
                                         live_remaining_ms(deadline));
        if (wait_ms <= 0) return fail("read-timeout");
        if (!live_wait_fd(conn.fd, POLLIN, wait_ms)) return fail("read-timeout");
        char       buffer[16384];
        const int  n = SSL_read(conn.ssl, buffer, sizeof(buffer));
        if (n > 0) {
            raw.append(buffer, static_cast<std::size_t>(n));
            if (raw.size() > hard_cap) return fail("response-too-large");
            if (header_end == std::string::npos) {
                const std::size_t at = raw.find("\r\n\r\n");
                if (at != std::string::npos) {
                    header_end = at + 4;
                    if (header_end > req.max_header_bytes) return fail("header-too-large");
                    const std::string head = to_lower_copy(raw.substr(0, header_end));
                    const std::size_t cl = head.find("content-length:");
                    if (cl != std::string::npos) {
                        std::size_t value  = 0;
                        bool        digits = false;
                        for (std::size_t i = cl + 15; i < head.size(); ++i) {
                            const char c = head[i];
                            if (c == ' ') continue;
                            if (c < '0' || c > '9') break;
                            digits = true;
                            value  = value * 10 + static_cast<std::size_t>(c - '0');
                        }
                        if (digits) content_length = value;
                    }
                    if (head.find("transfer-encoding:") != std::string::npos &&
                        head.find("chunked") != std::string::npos) {
                        chunked = true;
                    }
                    if (content_length != std::string::npos &&
                        content_length > req.max_body_bytes) {
                        return fail("response-too-large");
                    }
                }
            }
            if (header_end != std::string::npos) {
                const std::string_view body(raw.data() + header_end,
                                            raw.size() - header_end);
                if (chunked) {
                    std::string decoded;
                    bool        complete = false;
                    if (!live_decode_chunked(body, decoded, complete)) return fail("invalid-chunked");
                    if (complete) break;
                } else if (content_length != std::string::npos &&
                           body.size() >= content_length) {
                    break;
                } else if (body.size() > req.max_body_bytes) {
                    return fail("response-too-large");
                }
            }
        } else if (n == 0) {
            break;
        } else {
            const int e = SSL_get_error(conn.ssl, n);
            if (e == SSL_ERROR_ZERO_RETURN) break;
            if (e == SSL_ERROR_WANT_READ) continue;
            if (e == SSL_ERROR_WANT_WRITE) {
                const int wait_write = std::min<int>(static_cast<int>(req.read_timeout_ms),
                                                    live_remaining_ms(deadline));
                if (!live_wait_fd(conn.fd, POLLOUT, wait_write)) return fail("read-timeout");
                continue;
            }
            return fail("read-failed");
        }
    }
    out.raw        = std::move(raw);
    out.elapsed_ms = live_elapsed_ms(start);
    return out;
}

struct LiveHttpHead {
    int                               status     = 0;
    std::map<std::string, std::string> headers;
    std::size_t                       body_offset = 0;
    std::string                       error;
};

LiveHttpHead live_parse_head(std::string_view raw, std::size_t max_header_bytes) {
    LiveHttpHead h;
    const std::size_t end = raw.find("\r\n\r\n");
    if (end == std::string_view::npos) {
        h.error = "incomplete-head";
        return h;
    }
    if (end + 4 > max_header_bytes) {
        h.error = "header-too-large";
        return h;
    }
    h.body_offset = end + 4;
    const std::string_view head = raw.substr(0, end);
    if (head.rfind("HTTP/", 0) != 0) {
        h.error = "malformed-status";
        return h;
    }
    const std::size_t space = head.find(' ');
    if (space == std::string_view::npos) {
        h.error = "malformed-status";
        return h;
    }
    int  status = 0;
    bool digits = false;
    for (std::size_t i = space + 1; i < head.size(); ++i) {
        const char c = head[i];
        if (c < '0' || c > '9') break;
        digits = true;
        status = status * 10 + (c - '0');
    }
    if (!digits) {
        h.error = "malformed-status";
        return h;
    }
    h.status = status;
    std::size_t pos = head.find("\r\n");
    while (pos != std::string_view::npos) {
        const std::size_t line_start = pos + 2;
        const std::size_t line_end   = head.find("\r\n", line_start);
        const std::string_view line =
            head.substr(line_start, (line_end == std::string_view::npos ? head.size() : line_end) -
                                        line_start);
        const std::size_t colon = line.find(':');
        if (colon != std::string_view::npos && colon > 0) {
            h.headers[to_lower_copy(trim_copy(line.substr(0, colon)))] =
                trim_copy(line.substr(colon + 1));
        }
        if (line_end == std::string_view::npos) break;
        pos = line_end;
    }
    return h;
}

std::string live_response_body(const LiveHttpHead& head,
                               std::string_view raw,
                               std::size_t max_body_bytes,
                               std::string& error) {
    error.clear();
    const std::string_view body =
        raw.substr(std::min(head.body_offset, raw.size()));
    const auto te = head.headers.find("transfer-encoding");
    if (te != head.headers.end() &&
        to_lower_copy(te->second).find("chunked") != std::string::npos) {
        std::string decoded;
        bool        complete = false;
        if (!live_decode_chunked(body, decoded, complete) || !complete) {
            error = "invalid-chunked";
            return {};
        }
        if (decoded.size() > max_body_bytes) {
            error = "response-too-large";
            return {};
        }
        return decoded;
    }
    const auto cl = head.headers.find("content-length");
    if (cl != head.headers.end()) {
        std::size_t want   = 0;
        bool        digits = false;
        for (const char c : cl->second) {
            if (c == ' ') continue;
            if (c < '0' || c > '9') break;
            digits = true;
            want   = want * 10 + static_cast<std::size_t>(c - '0');
        }
        if (!digits) {
            error = "bad-content-length";
            return {};
        }
        if (want > max_body_bytes) {
            error = "response-too-large";
            return {};
        }
        if (body.size() < want) {
            error = "truncated-body";
            return {};
        }
        return std::string(body.substr(0, want));
    }
    if (body.size() > max_body_bytes) {
        error = "response-too-large";
        return {};
    }
    return std::string(body);
}

uint16_t live_url_port(const RailUrl& url) {
    std::string_view authority = url.authority;
    std::string_view port_text;
    if (!authority.empty() && authority.front() == '[') {
        const std::size_t close = authority.find(']');
        if (close != std::string_view::npos && close + 1 < authority.size() &&
            authority[close + 1] == ':') {
            port_text = authority.substr(close + 2);
        }
    } else {
        const std::size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) port_text = authority.substr(colon + 1);
    }
    if (port_text.empty()) return 443;
    unsigned long port = 0;
    try {
        port = std::stoul(std::string(port_text));
    } catch (...) {
        return 0;
    }
    if (port == 0 || port > 65535) return 0;
    return static_cast<uint16_t>(port);
}

} // namespace

std::string LiveFetchReceipt::canonical() const {
    std::ostringstream out;
    out << seq << '|' << ts_ns << '|' << url << '|' << final_url << '|' << host << '|'
        << resolved_ip << '|' << status << '|' << (tls_verified ? 1 : 0) << '|'
        << tls_peer_sha256 << '|' << bytes << '|' << elapsed_ms << '|' << content_sha256
        << '|' << (cache_hit ? 1 : 0) << '|' << code;
    return out.str();
}

LiveHttpsFetcher::LiveHttpsFetcher(LiveFetchOptions options)
    : options_(std::move(options)),
      rails_("cyber-net-rails-hmac-v2", options_.rail_budget) {
    for (const std::string& host : options_.allowed_hosts) {
        rails_.allow_host(host);
    }
}

void LiveHttpsFetcher::record(const std::string& url,
                              const std::string& final_url,
                              const std::string& host,
                              const std::string& resolved_ip,
                              int status,
                              bool tls_verified,
                              const std::string& tls_peer_sha256,
                              uint64_t bytes,
                              uint64_t elapsed_ms,
                              const std::string& content_sha256,
                              bool cache_hit,
                              const std::string& code) {
    LiveFetchReceipt r;
    r.seq             = ++seq_;
    r.ts_ns           = cyber::core::now_ns();
    r.url             = url;
    r.final_url       = final_url;
    r.host            = host;
    r.resolved_ip     = resolved_ip;
    r.status          = status;
    r.tls_verified    = tls_verified;
    r.tls_peer_sha256 = tls_peer_sha256;
    r.bytes           = bytes;
    r.elapsed_ms      = elapsed_ms;
    r.content_sha256  = content_sha256;
    r.cache_hit       = cache_hit;
    r.code            = code;
    r.signature_hmac_sha256 =
        cyber::core::hmac_sha256_hex(signing_key_, r.canonical());
    receipts_.push_back(std::move(r));
}

bool LiveHttpsFetcher::verify_receipt(const LiveFetchReceipt& receipt) const {
    if (receipt.signature_hmac_sha256.empty()) return false;
    return cyber::core::hmac_sha256_hex(signing_key_, receipt.canonical()) ==
           receipt.signature_hmac_sha256;
}

LiveHttpsFetcher::EgressReconciliation LiveHttpsFetcher::reconcile_egress(
    uint64_t observed_wire_calls) const {
    EgressReconciliation rec;
    rec.observed = observed_wire_calls;
    rec.receipts = receipts_.size();
    for (const LiveFetchReceipt& receipt : receipts_) {
        if (!verify_receipt(receipt)) {
            rec.ok     = false;
            rec.code   = "RED:EGRESS_UNACCOUNTED";
            rec.detail = "unsigned-or-tampered-receipt:seq=" + std::to_string(receipt.seq);
            return rec;
        }
    }
    if (observed_wire_calls > receipts_.size()) {
        rec.ok     = false;
        rec.code   = "RED:EGRESS_UNACCOUNTED";
        rec.detail = "wire-calls-without-receipt:" +
                     std::to_string(observed_wire_calls - receipts_.size());
        return rec;
    }
    rec.ok   = true;
    rec.code = "OK";
    return rec;
}

void LiveHttpsFetcher::cache_store(const std::string& url,
                                   int status,
                                   std::string content_type,
                                   std::string body) {
    if (options_.cache_capacity == 0) return;
    CacheEntry entry;
    entry.status       = status;
    entry.content_type = std::move(content_type);
    entry.body         = std::move(body);
    entry.tick         = ++cache_clock_;
    cache_[url]        = std::move(entry);
    while (cache_.size() > options_.cache_capacity) {
        auto victim = cache_.begin();
        for (auto it = cache_.begin(); it != cache_.end(); ++it) {
            if (it->second.tick < victim->second.tick) victim = it;
        }
        cache_.erase(victim);
    }
}

cyber::web::FetchResult LiveHttpsFetcher::fetch(const std::string& url,
                                                const std::string& user_agent) {
    cyber::web::FetchResult out;
    out.final_url = url;
    const LiveClock::time_point start = LiveClock::now();

    std::string current = url;
    for (std::size_t hop = 0; hop <= options_.max_redirects; ++hop) {
        const RailUrl parsed = parse_rail_url(current);
        if (!parsed.valid) {
            const bool tls_policy = parsed.reason == "plaintext-http-forbidden" ||
                                    parsed.reason == "scheme-must-be-https" ||
                                    parsed.reason == "not-hierarchical";
            record(current, current, "", "", 0, false, "", 0, live_elapsed_ms(start), "",
                   false, std::string(tls_policy ? "ETLS:" : "EDNS:") + parsed.reason);
            out.status    = 0;
            out.final_url = current;
            out.elapsed_ms = live_elapsed_ms(start);
            return out;
        }

        std::string host;
        std::string reason;
        NetRailError err = rails_.gate_deny_before_resolve(current, host, reason);
        if (err != NetRailError::OK) {
            record(current, current, host, "", 0, false, "", 0, live_elapsed_ms(start), "",
                   false, std::string(net_rail_error_name(err)) + ":" + reason);
            out.status     = 0;
            out.final_url  = current;
            out.elapsed_ms = live_elapsed_ms(start);
            return out;
        }

        err = rails_.gate_deny_before_request(parsed.path, reason);
        if (err != NetRailError::OK) {
            record(current, current, host, "", 0, false, "", 0, live_elapsed_ms(start), "",
                   false, std::string(net_rail_error_name(err)) + ":" + reason);
            out.status     = 0;
            out.final_url  = current;
            out.elapsed_ms = live_elapsed_ms(start);
            return out;
        }

        /* Per-host rate limit.  Refuse by default; the CLI opts into a bounded
         * wait.  The wait is a caller-side politeness delay, never a retry. */
        if (options_.per_host_min_interval_ms > 0) {
            const uint64_t now = live_epoch_ms();
            const auto     last = last_host_ms_.find(host);
            if (last != last_host_ms_.end() && now >= last->second &&
                now - last->second < options_.per_host_min_interval_ms) {
                const uint64_t wait_ms =
                    options_.per_host_min_interval_ms - (now - last->second);
                if (options_.wait_for_rate_limit &&
                    wait_ms <= options_.total_timeout_ms) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
                } else {
                    record(current, current, host, "", 0, false, "", 0,
                           live_elapsed_ms(start), "", false, "NODATA:rate-limited");
                    out.status     = 0;
                    out.final_url  = current;
                    out.elapsed_ms = live_elapsed_ms(start);
                    return out;
                }
            }
            last_host_ms_[host] = live_epoch_ms();
        }

        /* Bounded LRU cache: a repeat query is answered from the exact bytes
         * the earlier receipt bound, never from a second fetch. */
        if (auto cached = cache_.find(current); cached != cache_.end()) {
            cached->second.tick = ++cache_clock_;
            const std::string sha = cyber::core::sha256_hex(cached->second.body);
            record(current, current, host, "", cached->second.status, false, "",
                   cached->second.body.size(), live_elapsed_ms(start), sha, true, "OK");
            out.status       = cached->second.status;
            out.body         = cached->second.body;
            out.content_type = cached->second.content_type;
            out.final_url    = current;
            out.elapsed_ms   = live_elapsed_ms(start);
            return out;
        }

        const uint16_t port = live_url_port(parsed);
        if (port == 0) {
            record(current, current, host, "", 0, false, "", 0, live_elapsed_ms(start), "",
                   false, "EDNS:invalid-port");
            out.status     = 0;
            out.final_url  = current;
            out.elapsed_ms = live_elapsed_ms(start);
            return out;
        }

        std::vector<std::string> ips;
        if (hooks_.resolve) {
            ips = hooks_.resolve(host, port);
        } else {
            ips = live_resolve(host, port);
        }
        if (ips.empty()) {
            record(current, current, host, "", 0, false, "", 0, live_elapsed_ms(start), "",
                   false, "EDNS:dns-failed");
            out.status     = 0;
            out.final_url  = current;
            out.elapsed_ms = live_elapsed_ms(start);
            return out;
        }

        /* Gate 2 before any socket: pick only an address the SSRF blocklist
         * accepts.  The wire connects to this literal, never a re-resolved name. */
        std::string chosen_ip;
        std::string connect_reason;
        for (const std::string& candidate : ips) {
            if (rails_.gate_deny_before_connect(candidate, connect_reason) ==
                NetRailError::OK) {
                chosen_ip = candidate;
                break;
            }
        }
        if (chosen_ip.empty()) {
            record(current, current, host, ips.front(), 0, false, "", 0,
                   live_elapsed_ms(start), "", false, "EDENY:ssrf:" + connect_reason);
            out.status     = 0;
            out.final_url  = current;
            out.elapsed_ms = live_elapsed_ms(start);
            return out;
        }

        /* Reserve the worst case (full body cap, full wall timeout) before the
         * wire: the budget can only over-count, never over-fetch. */
        err = rails_.gate_turn_budget(options_.max_response_bytes,
                                     options_.total_timeout_ms, reason);
        if (err != NetRailError::OK) {
            record(current, current, host, chosen_ip, 0, false, "", 0,
                   live_elapsed_ms(start), "", false,
                   std::string(net_rail_error_name(err)) + ":" + reason);
            out.status     = 0;
            out.final_url  = current;
            out.elapsed_ms = live_elapsed_ms(start);
            return out;
        }

        LiveWireRequest wire_req;
        wire_req.host                 = host;
        wire_req.ip                   = chosen_ip;
        wire_req.port                 = port;
        wire_req.request              = live_build_request(
            parsed.authority, parsed.path,
            user_agent.empty() ? options_.user_agent : user_agent);
        wire_req.connect_timeout_ms   = options_.connect_timeout_ms;
        wire_req.handshake_timeout_ms = options_.handshake_timeout_ms;
        wire_req.read_timeout_ms      = options_.read_timeout_ms;
        wire_req.total_timeout_ms     = options_.total_timeout_ms;
        wire_req.max_header_bytes     = options_.max_header_bytes;
        wire_req.max_body_bytes       = options_.max_response_bytes;
        const LiveWireResponse wire_resp =
            hooks_.wire ? hooks_.wire(wire_req) : live_https_wire(wire_req);

        out.elapsed_ms += wire_resp.elapsed_ms;
        if (!wire_resp.error.empty()) {
            record(current, current, host, chosen_ip, 0, wire_resp.tls_verified,
                   wire_resp.tls_peer_sha256, 0, wire_resp.elapsed_ms, "", false,
                   "NODATA:" + wire_resp.error);
            out.status     = 0;
            out.final_url  = current;
            out.elapsed_ms = live_elapsed_ms(start);
            return out;
        }

        const LiveHttpHead head =
            live_parse_head(wire_resp.raw, options_.max_header_bytes);
        if (!head.error.empty()) {
            record(current, current, host, chosen_ip, 0, wire_resp.tls_verified,
                   wire_resp.tls_peer_sha256, wire_resp.raw.size(), wire_resp.elapsed_ms,
                   "", false, "EHTTP:" + head.error);
            out.status     = 0;
            out.final_url  = current;
            out.elapsed_ms = live_elapsed_ms(start);
            return out;
        }

        if (head.status >= 300 && head.status < 400) {
            const auto location = head.headers.find("location");
            if (location == head.headers.end()) {
                record(current, current, host, chosen_ip, head.status,
                       wire_resp.tls_verified, wire_resp.tls_peer_sha256, 0,
                       wire_resp.elapsed_ms, "", false, "EHTTP:redirect-without-location");
                out.status     = 0;
                out.final_url  = current;
                out.elapsed_ms = live_elapsed_ms(start);
                return out;
            }
            std::string target;
            std::string redirect_reason;
            err = rails_.gate_deny_redirect(current, location->second, target,
                                            redirect_reason);
            record(current, target.empty() ? location->second : target, host, chosen_ip,
                   head.status, wire_resp.tls_verified, wire_resp.tls_peer_sha256, 0,
                   wire_resp.elapsed_ms, "", false,
                   err == NetRailError::OK
                       ? "REDIRECT"
                       : std::string(net_rail_error_name(err)) + ":" + redirect_reason);
            if (err != NetRailError::OK) {
                out.status     = 0;
                out.final_url  = current;
                out.elapsed_ms = live_elapsed_ms(start);
                return out;
            }
            current = target;
            continue;
        }

        std::string body_error;
        std::string body = live_response_body(head, wire_resp.raw,
                                              options_.max_response_bytes, body_error);
        if (!body_error.empty()) {
            record(current, current, host, chosen_ip, head.status,
                   wire_resp.tls_verified, wire_resp.tls_peer_sha256, 0,
                   wire_resp.elapsed_ms, "", false, "NODATA:" + body_error);
            out.status     = 0;
            out.final_url  = current;
            out.elapsed_ms = live_elapsed_ms(start);
            return out;
        }

        if (options_.enforce_content_gate && parsed.path != "/robots.txt") {
            /* robots.txt is control metadata, never ingested content: its
             * "Disallow: /" lines would otherwise quarantine it as ROBOTS and
             * make every honest site look unreachable.  Every other gate
             * (scheme, allowlist, SSRF, budget, size, TLS) still applies. */
            uint32_t    quarantine_mask = QUARANTINE_NONE;
            err = rails_.gate_deny_before_ingest(body, quarantine_mask, reason);
            if (err != NetRailError::OK) {
                record(current, current, host, chosen_ip, head.status,
                       wire_resp.tls_verified, wire_resp.tls_peer_sha256, body.size(),
                       wire_resp.elapsed_ms, cyber::core::sha256_hex(body), false,
                       std::string(net_rail_error_name(err)) + ":" + reason);
                out.status     = 0;
                out.final_url  = current;
                out.elapsed_ms = live_elapsed_ms(start);
                return out;
            }
        }

        const std::string content_sha = cyber::core::sha256_hex(body);
        record(current, current, host, chosen_ip, head.status, wire_resp.tls_verified,
               wire_resp.tls_peer_sha256, body.size(), wire_resp.elapsed_ms,
               content_sha, false, "OK");
        std::string content_type;
        if (const auto ct = head.headers.find("content-type"); ct != head.headers.end()) {
            content_type = ct->second;
        }
        cache_store(current, head.status, content_type, body);
        out.status       = head.status;
        out.body         = std::move(body);
        out.content_type = std::move(content_type);
        out.final_url    = current;
        out.elapsed_ms   = live_elapsed_ms(start);
        return out;
    }

    record(current, current, "", "", 0, false, "", 0, live_elapsed_ms(start), "", false,
           "NODATA:too-many-redirects");
    out.status     = 0;
    out.final_url  = current;
    out.elapsed_ms = live_elapsed_ms(start);
    return out;
}

/* ----------------------------------------------------------------------------
 * Cut-wire judges: pure verdicts, no I/O.
 * ---------------------------------------------------------------------------- */

namespace {

std::string live_json_quote(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 2);
    out.push_back('"');
    for (const char c : text) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    const auto u = static_cast<unsigned char>(c);
                    out += "\\u00";
                    out.push_back(kHex[(u >> 4) & 0x0Fu]);
                    out.push_back(kHex[u & 0x0Fu]);
                } else {
                    out.push_back(c);
                }
        }
    }
    out.push_back('"');
    return out;
}

std::string live_fixed6(double value) {
    std::ostringstream out;
    out.setf(std::ios::fixed);
    out.precision(6);
    out << value;
    return out.str();
}

} // namespace

std::string SearchImprovementVerdict::to_json() const {
    std::string out = "{\"ok\":";
    out += ok ? "true" : "false";
    out += ",\"code\":" + live_json_quote(code);
    out += ",\"ndcg_gain\":" + live_fixed6(ndcg_gain);
    out += ",\"declared_mde\":" + live_fixed6(declared_mde);
    out += ",\"latency_ms_before\":" + live_fixed6(latency_ms_before);
    out += ",\"latency_ms_after\":" + live_fixed6(latency_ms_after);
    out += ",\"heldout_queries\":" + std::to_string(heldout_queries);
    out.push_back('}');
    return out;
}

SearchImprovementVerdict judge_search_improvement(double latency_ms_before,
                                                  double latency_ms_after,
                                                  double ndcg_before,
                                                  double ndcg_after,
                                                  size_t heldout_queries,
                                                  double declared_mde) {
    SearchImprovementVerdict v;
    v.latency_ms_before = latency_ms_before;
    v.latency_ms_after  = latency_ms_after;
    v.declared_mde      = declared_mde;
    v.heldout_queries   = heldout_queries;
    v.ndcg_gain         = ndcg_after - ndcg_before;
    if (heldout_queries == 0) {
        v.code = "NODATA:no-relevance-labels";
        return v;
    }
    if (!(declared_mde > 0.0)) {
        v.code = "NODATA:no-declared-mde";
        return v;
    }
    if (!(v.ndcg_gain >= declared_mde)) {
        v.code = "REJECTED:no-relevance-win";
        return v;
    }
    v.ok   = true;
    v.code = "OK";
    return v;
}

std::string QuarantineMechanismVerdict::to_json() const {
    std::string out = "{\"ok\":";
    out += ok ? "true" : "false";
    out += ",\"capability\":";
    out += capability ? "true" : "false";
    out += ",\"mechanism\":" + live_json_quote(mechanism);
    out += ",\"code\":" + live_json_quote(code);
    out += ",\"detail\":" + live_json_quote(detail);
    out.push_back('}');
    return out;
}

QuarantineMechanismVerdict judge_quarantined_mechanism(std::string_view mechanism,
                                                       bool beats_matched_control,
                                                       bool independent_replication,
                                                       bool claims_quantum_speedup) {
    QuarantineMechanismVerdict v;
    v.mechanism = std::string(mechanism);
    if (mechanism == "time-crystal") {
        /* A quantum-speedup claim is an overclaim regardless of any other
         * evidence, and never becomes a capability. */
        if (claims_quantum_speedup) {
            v.code   = "CW_TIME_CRYSTAL_OVERCLAIM";
            v.detail = "quantum-speedup-claim";
            return v;
        }
        if (!beats_matched_control) {
            v.code   = "NODATA:no-matched-control-win";
            v.detail = "no matched-control win";
            return v;
        }
        if (!independent_replication) {
            v.code   = "NODATA:no-independent-replication";
            v.detail = "single-lab only";
            return v;
        }
        /* Clean classical evidence, but time-crystal computation stays
         * quarantined as hype: it is never promoted to a capability. */
        v.ok         = true;
        v.capability = false;
        v.code       = "OK:quarantined-not-a-capability";
        v.detail     = "classical evidence only; quarantine holds";
        return v;
    }
    if (mechanism == "plasma-reservoir") {
        if (!beats_matched_control) {
            v.code   = "CW_PLASMA_COMPUTE_OVERCLAIM";
            v.detail = "no matched-control win; retired";
            return v;
        }
        if (claims_quantum_speedup) {
            v.code   = "CW_PLASMA_COMPUTE_OVERCLAIM";
            v.detail = "quantum-speedup-claim";
            return v;
        }
        if (!independent_replication) {
            v.code   = "NODATA:no-independent-replication";
            v.detail = "single-lab only";
            return v;
        }
        v.ok         = true;
        v.capability = true;
        v.code       = "OK";
        v.detail     = "classical algorithm, matched control + replication";
        return v;
    }
    v.code   = "NODATA:unknown-mechanism";
    v.detail = "no kill line registered";
    return v;
}

} // namespace cyber::net_search
