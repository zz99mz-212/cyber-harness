#include "cyber/web_research.hpp"

#include "cyber/core.hpp"
#include "cyber/fortress.hpp"
#include "cyber/net_search.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>
#include <utility>

namespace cyber::web {

namespace {

/* ------------------------------------------------------------------ text */

bool is_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

std::string to_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string trim(std::string_view s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && is_space(s[b])) ++b;
    while (e > b && is_space(s[e - 1])) --e;
    return std::string(s.substr(b, e - b));
}

std::string collapse_ws(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    bool pending_space = false;
    for (char c : s) {
        if (is_space(c)) {
            pending_space = !out.empty();
            continue;
        }
        if (pending_space) out.push_back(' ');
        pending_space = false;
        out.push_back(c);
    }
    return out;
}

std::vector<std::string> tokenize(std::string_view text) {
    std::vector<std::string> words;
    std::string cur;
    for (char c : text) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_') {
            cur.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        } else if (!cur.empty()) {
            words.push_back(std::move(cur));
            cur.clear();
        }
    }
    if (!cur.empty()) words.push_back(std::move(cur));
    return words;
}

bool contains_ci(std::string_view haystack_lower, std::string_view needle) {
    if (needle.empty()) return false;
    return haystack_lower.find(to_lower(needle)) != std::string_view::npos;
}

void append_utf8(std::string& out, uint32_t cp) {
    if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
        out.push_back('?');
        return;
    }
    if (cp < 0x80u) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

/* Decodes the common named entities plus decimal/hex numeric references.
 * Unknown entities are left verbatim; nothing is dropped silently. */
std::string html_unescape(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    size_t i = 0;
    while (i < in.size()) {
        if (in[i] != '&') {
            out.push_back(in[i++]);
            continue;
        }
        const size_t semi = in.find(';', i + 1);
        if (semi == std::string_view::npos || semi - i > 12) {
            out.push_back('&');
            ++i;
            continue;
        }
        const std::string_view ent = in.substr(i + 1, semi - i - 1);
        if (ent == "amp") {
            out.push_back('&');
        } else if (ent == "lt") {
            out.push_back('<');
        } else if (ent == "gt") {
            out.push_back('>');
        } else if (ent == "quot") {
            out.push_back('"');
        } else if (ent == "apos") {
            out.push_back('\'');
        } else if (ent == "nbsp") {
            out.push_back(' ');
        } else if (!ent.empty() && ent[0] == '#') {
            uint32_t cp = 0;
            bool ok = false;
            if (ent.size() > 2 && (ent[1] == 'x' || ent[1] == 'X')) {
                for (size_t k = 2; k < ent.size(); ++k) {
                    const char c = ent[k];
                    uint32_t digit = 0;
                    if (c >= '0' && c <= '9') digit = static_cast<uint32_t>(c - '0');
                    else if (c >= 'a' && c <= 'f') digit = static_cast<uint32_t>(c - 'a') + 10u;
                    else if (c >= 'A' && c <= 'F') digit = static_cast<uint32_t>(c - 'A') + 10u;
                    else { ok = false; break; }
                    cp = cp * 16u + digit;
                    ok = true;
                }
            } else if (ent.size() > 1) {
                for (size_t k = 1; k < ent.size(); ++k) {
                    const char c = ent[k];
                    if (c < '0' || c > '9') { ok = false; break; }
                    cp = cp * 10u + static_cast<uint32_t>(c - '0');
                    ok = true;
                }
            }
            if (ok) {
                append_utf8(out, cp);
            } else {
                out.append(in.substr(i, semi - i + 1));
            }
        } else {
            out.append(in.substr(i, semi - i + 1));
        }
        i = semi + 1;
    }
    return out;
}

/* ------------------------------------------------------------------- url */

std::string strip_fragment(std::string s) {
    const size_t hash = s.find('#');
    if (hash != std::string::npos) s.resize(hash);
    return s;
}

bool is_scheme_char(char c) noexcept {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '+' || c == '-' || c == '.';
}

/* Lowercase scheme before its ':'.  Works for non-hierarchical schemes too
 * (javascript:, data:, mailto:), so the gate can name what it refuses. */
std::string scheme_of(std::string_view url) {
    const size_t colon = url.find(':');
    if (colon == std::string_view::npos || colon == 0) return {};
    const std::string scheme = to_lower(url.substr(0, colon));
    if (!std::isalpha(static_cast<unsigned char>(scheme[0]))) return {};
    for (char c : scheme) {
        if (!is_scheme_char(c)) return {};
    }
    return scheme;
}

/* One parsed absolute URL.  It is the single source of truth for both the
 * security gate and the transport request, so the host that is judged is the
 * host that is fetched.  Userinfo is discarded, never merged into the host. */
struct UrlParts {
    std::string scheme; /* lowercase, without "://" */
    std::string host;   /* lowercase; IPv6 brackets stripped */
    std::string port;   /* digits only; empty when absent */
    std::string path;   /* starts with '/', query kept, fragment dropped */
    bool        ipv6 = false;
    bool        valid = false;
    std::string error;  /* typed reason when !valid */

    std::string host_display() const { return ipv6 ? "[" + host + "]" : host; }

    std::string origin() const {
        std::string out = scheme + "://" + host_display();
        if (!port.empty()) {
            out.push_back(':');
            out += port;
        }
        return out;
    }

    /* Canonical URL handed to the transport: lowercase scheme/host, no
     * userinfo, explicit path.  Nothing before '@' survives to be re-parsed
     * by a transport with different URL rules than the gate. */
    std::string canonical() const { return origin() + path; }
};

bool valid_port(std::string_view port) noexcept {
    if (port.empty() || port.size() > 5) return false;
    uint32_t value = 0;
    for (char c : port) {
        if (c < '0' || c > '9') return false;
        value = value * 10u + static_cast<uint32_t>(c - '0');
    }
    return value != 0 && value <= 65535u;
}

UrlParts parse_url(std::string_view url) {
    UrlParts p;
    p.scheme = scheme_of(url);
    if (p.scheme.empty()) {
        p.error = "no-scheme";
        return p;
    }
    const size_t colon = url.find(':');
    if (url.substr(colon + 1, 2) != "//") {
        p.error = "not-hierarchical";
        return p;
    }
    const size_t b = colon + 3;
    const size_t e = url.find_first_of("/?#", b);
    const std::string_view authority = url.substr(b, (e == std::string_view::npos ? url.size() : e) - b);
    if (authority.empty()) {
        p.error = "empty-host";
        return p;
    }
    /* Control bytes, spaces, backslashes and non-ASCII cannot be part of an
     * authority we can judge unambiguously: a transport (or a browser) may
     * treat them as separators.  Fail closed instead of guessing. */
    for (char c : authority) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7f || c == '\\' || u >= 0x80) {
            p.error = "invalid-authority-char";
            return p;
        }
    }
    const size_t first_at = authority.find('@');
    std::string_view hostport = authority;
    if (first_at != std::string_view::npos) {
        /* Two literal '@' are ambiguous (RFC 3986 forbids '@' in userinfo while
         * browsers use the last one): refuse rather than pick a side. */
        if (authority.find('@', first_at + 1) != std::string_view::npos) {
            p.error = "ambiguous-userinfo";
            return p;
        }
        hostport = authority.substr(first_at + 1);
    }
    if (hostport.empty()) {
        p.error = "empty-host";
        return p;
    }
    if (hostport[0] == '[') {
        const size_t close = hostport.find(']');
        if (close == std::string_view::npos || close == 1) {
            p.error = "bad-ipv6";
            return p;
        }
        const std::string_view inner = hostport.substr(1, close - 1);
        for (char c : inner) {
            const unsigned char u = static_cast<unsigned char>(c);
            if (!(std::isxdigit(u) != 0 || c == ':' || c == '.')) {
                p.error = "bad-ipv6";
                return p;
            }
        }
        const std::string_view tail = hostport.substr(close + 1);
        if (!tail.empty()) {
            if (tail[0] != ':') {
                p.error = "bad-ipv6-tail";
                return p;
            }
            p.port = std::string(tail.substr(1));
        }
        p.host = to_lower(inner);
        p.ipv6 = true;
    } else {
        std::string_view host = hostport;
        const size_t c = hostport.find(':');
        if (c != std::string_view::npos) {
            if (hostport.find(':', c + 1) != std::string_view::npos) {
                p.error = "unbracketed-ipv6";
                return p;
            }
            host = hostport.substr(0, c);
            p.port = std::string(hostport.substr(c + 1));
        }
        if (host.empty()) {
            p.error = "empty-host";
            return p;
        }
        for (char ch : host) {
            const unsigned char u = static_cast<unsigned char>(ch);
            if (!(std::isalnum(u) != 0 || ch == '-' || ch == '.' || ch == '_')) {
                p.error = "invalid-host-char";
                return p;
            }
        }
        p.host = to_lower(host);
    }
    if (!p.port.empty() && !valid_port(p.port)) {
        p.error = "bad-port";
        return p;
    }
    if (e == std::string_view::npos) {
        p.path = "/";
    } else {
        std::string rest(url.substr(e));
        const size_t hash = rest.find('#');
        if (hash != std::string::npos) rest.resize(hash);
        if (rest.empty() || rest[0] == '#') {
            p.path = "/";
        } else if (rest[0] == '?') {
            p.path = "/" + rest;
        } else {
            p.path = rest;
        }
    }
    for (char c : p.path) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f) {
            p.error = "invalid-path-char";
            return p;
        }
    }
    p.valid = true;
    return p;
}

/* Display/accounting key: the parsed host, or empty when the URL is not one we
 * can judge.  Never the text before '@'. */
std::string domain_of(std::string_view url) {
    const UrlParts p = parse_url(url);
    return p.valid ? p.host : std::string();
}

std::string path_of(std::string_view url) {
    const size_t p = url.find("://");
    if (p == std::string_view::npos) return "/";
    const size_t b = url.find('/', p + 3);
    if (b == std::string_view::npos) return "/";
    return strip_fragment(std::string(url.substr(b)));
}

bool is_http_url(std::string_view url) {
    return url.rfind("http://", 0) == 0 || url.rfind("https://", 0) == 0;
}

std::string resolve_url(std::string_view base, std::string_view href) {
    if (href.empty() || href[0] == '#') return {};
    const std::string h(href);
    if (is_http_url(h)) return strip_fragment(h);

    const size_t scheme_end = base.find("://");
    if (scheme_end == std::string_view::npos) return {};
    const std::string scheme(base.substr(0, scheme_end));
    const size_t host_end = base.find('/', scheme_end + 3);
    const std::string origin(base.substr(0, host_end == std::string_view::npos ? base.size() : host_end));

    if (h.rfind("//", 0) == 0) return strip_fragment(scheme + ":" + h);
    if (h[0] == '/') return strip_fragment(origin + h);

    std::string path(base.substr(origin.size()));
    const size_t q = path.find('?');
    if (q != std::string::npos) path.resize(q);
    const size_t slash = path.rfind('/');
    std::string dir = (slash == std::string::npos) ? std::string("/") : path.substr(0, slash + 1);
    if (dir.empty()) dir = "/";
    return strip_fragment(origin + dir + h);
}

std::string percent_encode(std::string_view s) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 3);
    for (unsigned char c : s) {
        const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                                (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                                c == '.' || c == '~';
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[(c >> 4) & 0x0F]);
            out.push_back(hex[c & 0x0F]);
        }
    }
    return out;
}

std::string expand_template(std::string_view tmpl, std::string_view query_text) {
    const std::string marker = "{query}";
    const size_t pos = tmpl.find(marker);
    if (pos == std::string_view::npos) return {};
    std::string out(tmpl.substr(0, pos));
    out += percent_encode(query_text);
    out.append(tmpl.substr(pos + marker.size()));
    return out;
}

/* ------------------------------------------------------------------- html */

struct TextBlock {
    std::string text;
    bool        heading = false;
};

bool is_block_tag(std::string_view name) {
    static const std::set<std::string_view> kBlocks = {
        "p", "div", "li", "ul", "ol", "br", "section", "article", "header",
        "footer", "td", "th", "tr", "table", "blockquote", "pre", "dd", "dt",
        "h1", "h2", "h3", "h4", "h5", "h6", "title", "main", "nav", "aside"};
    return kBlocks.count(name) != 0;
}

/* Defensive HTML -> text blocks.  Script/style bodies and comments never
 * become text; block-level tags split passages; entities are decoded. */
std::vector<TextBlock> html_blocks(std::string_view html) {
    std::vector<TextBlock> out;
    std::string cur;
    bool in_script = false;
    bool in_style  = false;
    bool heading   = false;

    auto flush = [&]() {
        const std::string text = collapse_ws(html_unescape(cur));
        if (!text.empty()) out.push_back(TextBlock{text, heading});
        cur.clear();
    };

    size_t i = 0;
    while (i < html.size()) {
        if (html[i] != '<') {
            if (!in_script && !in_style) cur.push_back(html[i]);
            ++i;
            continue;
        }
        if (html.compare(i, 4, "<!--") == 0) {
            const size_t end = html.find("-->", i + 4);
            i = (end == std::string_view::npos) ? html.size() : end + 3;
            continue;
        }
        const size_t close = html.find('>', i + 1);
        if (close == std::string_view::npos) break;
        const std::string_view tag = html.substr(i + 1, close - i - 1);
        size_t p = 0;
        bool closing = false;
        if (!tag.empty() && tag[0] == '/') {
            closing = true;
            p = 1;
        }
        const size_t name_start = p;
        while (p < tag.size() &&
               (std::isalnum(static_cast<unsigned char>(tag[p])) || tag[p] == '-')) {
            ++p;
        }
        const std::string name = to_lower(tag.substr(name_start, p - name_start));

        if (name == "script") {
            if (closing) { in_script = false; flush(); }
            else in_script = true;
        } else if (name == "style") {
            if (closing) { in_style = false; flush(); }
            else in_style = true;
        } else if (name.size() == 2 && name[0] == 'h' && name[1] >= '1' && name[1] <= '6') {
            if (closing) { flush(); heading = false; }
            else { flush(); heading = true; }
        } else if (is_block_tag(name)) {
            flush();
        }
        i = close + 1;
    }
    flush();
    return out;
}

std::string extract_title(std::string_view html) {
    const std::string lower = to_lower(html);
    const size_t open = lower.find("<title");
    if (open == std::string::npos) return {};
    const size_t gt = lower.find('>', open);
    if (gt == std::string::npos) return {};
    const size_t end = lower.find("</title", gt);
    if (end == std::string::npos) return {};
    const std::string_view raw = html.substr(gt + 1, end - gt - 1);
    std::string text;
    bool in_tag = false;
    for (char c : raw) {
        if (c == '<') in_tag = true;
        else if (c == '>') in_tag = false;
        else if (!in_tag) text.push_back(c);
    }
    return collapse_ws(html_unescape(text));
}

std::vector<std::string> extract_links(std::string_view html, std::string_view base) {
    std::vector<std::string> out;
    const std::string lower = to_lower(html);
    size_t pos = 0;
    while ((pos = lower.find("<a", pos)) != std::string::npos) {
        const size_t tag_end = lower.find('>', pos);
        if (tag_end == std::string::npos) break;
        const std::string_view tag = html.substr(pos, tag_end - pos);
        const std::string tag_lower = to_lower(tag);
        size_t h = tag_lower.find("href");
        while (h != std::string::npos &&
               !(h == 0 || is_space(tag_lower[h - 1]) || tag_lower[h - 1] == '/')) {
            h = tag_lower.find("href", h + 4);
        }
        if (h != std::string::npos) {
            const size_t eq = tag_lower.find('=', h + 4);
            if (eq != std::string::npos) {
                size_t v = eq + 1;
                while (v < tag.size() && is_space(tag[v])) ++v;
                std::string href;
                if (v < tag.size() && (tag[v] == '"' || tag[v] == '\'')) {
                    const char quote = tag[v];
                    const size_t e = tag.find(quote, v + 1);
                    if (e != std::string_view::npos) href = std::string(tag.substr(v + 1, e - v - 1));
                } else {
                    size_t e = v;
                    while (e < tag.size() && !is_space(tag[e])) ++e;
                    href = std::string(tag.substr(v, e - v));
                }
                std::string resolved = resolve_url(base, html_unescape(href));
                if (!resolved.empty()) out.push_back(std::move(resolved));
            }
        }
        pos = tag_end + 1;
    }
    return out;
}

/* ---------------------------------------------------------------- robots */

struct RobotsRules {
    bool                     disallow_all = false;
    std::vector<std::string> disallow;
};

RobotsRules parse_robots(std::string_view body) {
    struct Group {
        std::vector<std::string> agents;
        std::vector<std::string> disallow;
    };
    std::vector<Group> groups;
    Group cur;

    auto flush_group = [&]() {
        if (!cur.agents.empty() || !cur.disallow.empty()) groups.push_back(cur);
        cur = Group{};
    };

    size_t start = 0;
    while (start <= body.size()) {
        size_t end = body.find('\n', start);
        if (end == std::string_view::npos) end = body.size();
        std::string line(body.substr(start, end - start));
        start = end + 1;
        const size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        line = trim(line);
        if (line.empty()) continue;
        const size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        const std::string key = to_lower(trim(line.substr(0, colon)));
        const std::string value = trim(line.substr(colon + 1));
        if (key == "user-agent") {
            if (!cur.disallow.empty()) flush_group();
            cur.agents.push_back(to_lower(value));
        } else if (key == "disallow") {
            cur.disallow.push_back(value);
        }
    }
    flush_group();

    RobotsRules rules;
    for (const Group& g : groups) {
        bool relevant = false;
        for (const std::string& a : g.agents) {
            if (a == "*" || a.find("cyber") != std::string::npos) relevant = true;
        }
        if (!relevant) continue;
        for (const std::string& d : g.disallow) {
            if (d.empty()) continue;
            if (d == "/") rules.disallow_all = true;
            else rules.disallow.push_back(d);
        }
    }
    return rules;
}

bool robots_allows(const RobotsRules& rules, std::string_view path) {
    if (rules.disallow_all) return false;
    for (const std::string& d : rules.disallow) {
        if (path.rfind(d, 0) == 0) return false;
    }
    return true;
}

/* ----------------------------------------------------------------- cache */

class ResponseCache {
public:
    explicit ResponseCache(const std::string& path) {
        if (path.empty()) return;
        try {
            const auto& api = cyber::sqlite::Api::get();
            const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
            if (api.open_v2(path.c_str(), &db_, flags, nullptr) != SQLITE_OK) {
                if (db_ != nullptr) {
                    api.close_v2(db_);
                    db_ = nullptr;
                }
                return;
            }
            api.busy_timeout(db_, 5000);
            char* err = nullptr;
            api.exec(db_,
                     "CREATE TABLE IF NOT EXISTS web_cache("
                     "url TEXT PRIMARY KEY, sha256 TEXT NOT NULL, status INTEGER NOT NULL,"
                     "content_type TEXT, final_url TEXT, body BLOB, fetched_at INTEGER NOT NULL);",
                     nullptr, nullptr, &err);
            if (err != nullptr) api.free(err);
        } catch (...) {
            db_ = nullptr;
        }
    }

    ~ResponseCache() {
        if (db_ != nullptr) {
            try {
                cyber::sqlite::Api::get().close_v2(db_);
            } catch (...) {
            }
            db_ = nullptr;
        }
    }

    ResponseCache(const ResponseCache&) = delete;
    ResponseCache& operator=(const ResponseCache&) = delete;

    bool enabled() const noexcept { return db_ != nullptr; }

    std::optional<FetchResult> get(const std::string& url) const {
        if (db_ == nullptr) return std::nullopt;
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* raw = nullptr;
        if (api.prepare_v2(db_,
                          "SELECT status, content_type, final_url, body FROM web_cache WHERE url=?1",
                          -1, &raw, nullptr) != SQLITE_OK) {
            return std::nullopt;
        }
        api.bind_text(raw, 1, url.c_str(), static_cast<int>(url.size()), CYBER_SQLITE_TRANSIENT);
        std::optional<FetchResult> out;
        if (api.step(raw) == SQLITE_ROW) {
            auto column = [&](int col) {
                const unsigned char* t = api.column_text(raw, col);
                if (t == nullptr) return std::string();
                return std::string(reinterpret_cast<const char*>(t),
                                   static_cast<size_t>(api.column_bytes(raw, col)));
            };
            FetchResult r;
            r.status = api.column_int(raw, 0);
            r.content_type = column(1);
            r.final_url = column(2);
            r.body = column(3);
            out = std::move(r);
        }
        api.finalize(raw);
        return out;
    }

    void put(const std::string& url, const FetchResult& r) {
        if (db_ == nullptr) return;
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* raw = nullptr;
        if (api.prepare_v2(db_,
                          "INSERT OR REPLACE INTO web_cache"
                          "(url, sha256, status, content_type, final_url, body, fetched_at)"
                          "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                          -1, &raw, nullptr) != SQLITE_OK) {
            return;
        }
        const std::string sha = cyber::core::sha256_hex(r.body);
        api.bind_text(raw, 1, url.c_str(), static_cast<int>(url.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(raw, 2, sha.c_str(), static_cast<int>(sha.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_int(raw, 3, r.status);
        api.bind_text(raw, 4, r.content_type.c_str(), static_cast<int>(r.content_type.size()),
                      CYBER_SQLITE_TRANSIENT);
        api.bind_text(raw, 5, r.final_url.c_str(), static_cast<int>(r.final_url.size()),
                      CYBER_SQLITE_TRANSIENT);
        api.bind_text(raw, 6, r.body.c_str(), static_cast<int>(r.body.size()),
                      CYBER_SQLITE_TRANSIENT);
        api.bind_int64(raw, 7, static_cast<int64_t>(cyber::core::now_ns()));
        api.step(raw);
        api.finalize(raw);
    }

private:
    sqlite3* db_ = nullptr;
};

/* --------------------------------------------------------------- session */

enum class RobotsVerdict { Allow, Refuse, Unavailable };

using cyber::net_search::NetRailError;
using cyber::net_search::NetRails;

struct Session {
    Session(const Fetcher& f, const WebOptions& o, const WebResearchPolicy& p,
            ResponseCache& c)
        : fetcher(f), opt(o), policy(p), cache(c) {
        for (const std::string& host : p.allowed_hosts) rails.allow_host(host);
        enforce_allowlist = !p.allowed_hosts.empty();
    }

    const Fetcher&                    fetcher;
    const WebOptions&                 opt;
    const WebResearchPolicy&          policy;
    ResponseCache&                    cache;
    NetRails                          rails;
    bool                              enforce_allowlist = false;
    std::map<std::string, uint64_t>    domain_calls;
    std::map<std::string, RobotsRules> robots;
    std::set<std::string>              robots_unavailable;
    std::vector<std::string>           nodata; /* typed refusals raised below */
};

/* True for an IPv4/IPv6 literal host: those go through the SSRF connect gate
 * even when the operator allowlisted them.  A name is never treated as an IP. */
bool looks_like_ip_literal(const std::string& host) {
    if (host.find(':') != std::string::npos) return true; /* IPv6 */
    if (host.empty()) return false;
    bool has_dot = false;
    for (char c : host) {
        if (c == '.') {
            has_dot = true;
        } else if (!std::isdigit(static_cast<unsigned char>(c))) {
            return false;
        }
    }
    return has_dot;
}

bool is_loopback_literal(const std::string& host) {
    return host == "::1" || host.rfind("127.", 0) == 0;
}

/* Loopback names resolve to the loopback interface: treat them as SSRF
 * material exactly like 127.0.0.1 / ::1, never as an ordinary allowlisted
 * name.  Matched on the parsed host, so userinfo cannot smuggle one in. */
bool is_loopback_name(const std::string& host) {
    if (host == "localhost") return true;
    constexpr std::string_view kSuffix = ".localhost";
    return host.size() > kSuffix.size() &&
           host.compare(host.size() - kSuffix.size(), kSuffix.size(), kSuffix) == 0;
}

/* Pre-transport gate.  Empty string means "may fetch"; otherwise the return is
 * a typed NODATA reason and the injected fetcher is never called, so no socket
 * can have been opened for the refused URL.  On success `out_parts` carries the
 * exact parse the transport request is built from (no re-parse, no TOCTOU). */
std::string gate_url(Session& s, const std::string& url, UrlParts* out_parts = nullptr) {
    const std::string scheme = scheme_of(url);
    if (scheme != "http" && scheme != "https") {
        return "NODATA:scheme-not-allowed:" +
               (scheme.empty() ? std::string("none") : scheme) + ":" + url;
    }
    const UrlParts parts = parse_url(url);
    if (!parts.valid) return "NODATA:bad-url:" + parts.error + ":" + url;
    if (out_parts != nullptr) *out_parts = parts;
    const std::string& host = parts.host;
    /* TLS is non-negotiable: cleartext is only even considered for loopback,
     * and loopback names are then refused by the SSRF gate below.  There is no
     * insecure-skip switch anywhere on this path. */
    if (scheme == "http" && !is_loopback_literal(host) && !is_loopback_name(host)) {
        return "NODATA:plaintext-http-forbidden:" + url;
    }
    if (is_loopback_name(host)) {
        return "NODATA:ssrf-blocked:" + host + ":loopback-hostname";
    }
    if (looks_like_ip_literal(host)) {
        std::string reason;
        if (s.rails.gate_deny_before_connect(host, reason) != NetRailError::OK) {
            const std::string shown =
                host.find(':') == std::string::npos ? host : "[" + host + "]";
            return "NODATA:ssrf-blocked:" + shown + ":" + reason;
        }
    }
    if (s.enforce_allowlist) {
        std::string out_host;
        std::string reason;
        /* Judge the canonical URL - the same string the transport receives. */
        if (s.rails.gate_deny_before_resolve(parts.canonical(), out_host, reason) !=
            NetRailError::OK) {
            const std::string shown = out_host.empty() ? host : out_host;
            if (reason.rfind("host-not-in-allowlist", 0) == 0) {
                return "NODATA:host-not-allowed:" + shown + ":" + reason;
            }
            /* e.g. plaintext http in allowlist mode: still typed, not a fetch. */
            return "NODATA:rail-refused:" + shown + ":" + reason;
        }
    }
    return {};
}

/* One transport attempt plus everything the caller must receipt explicitly. */
struct FetchAttempt {
    FetchResult result;
    std::string nodata;         /* typed refusal / timeout / cap / U08; empty on success */
    std::string quarantine_reason; /* non-empty: U08 refused the bytes */
    std::string content_sha256;    /* SHA-256 of the exact bytes accepted/capped */
    bool        truncated = false;
    uint64_t    original_bytes = 0;
    uint64_t    fetched_at_ns = 0;
};

/* Bounded explicit redirect hops.  A redirect is never followed by the
 * transport on our behalf: the target is gated first, then fetched. */
constexpr int kMaxRedirects = 3;

/* What the bytes are for.  Content is screened by the U08 airlock before it can
 * be cached or parsed; control metadata (robots.txt) is parsed into rules and
 * never ingested as content, so a BOM or "Disallow: /" line in it is not an
 * injection and must not make every honest site look unreachable. */
enum class FetchPurpose : uint8_t { Content, ControlMetadata };

FetchAttempt fetch_url(Session& s, const std::string& url,
                       FetchPurpose purpose = FetchPurpose::Content) {
    FetchAttempt out;
    ++s.domain_calls[domain_of(url)];
    std::string current = url;

    for (int hop = 0;; ++hop) {
        UrlParts parts;
        if (std::string why = gate_url(s, current, &parts); !why.empty()) {
            out.nodata = std::move(why);
            out.result.final_url = current;
            s.nodata.push_back(out.nodata);
            return out;
        }
        /* The transport gets exactly the URL the gate judged: userinfo removed,
         * scheme/host lowercased, path explicit.  It never re-parses the raw input. */
        const std::string canonical = parts.canonical();
        if (std::optional<FetchResult> hit = s.cache.get(canonical)) {
            out.result = *hit;
            out.fetched_at_ns = cyber::core::now_ns();
            out.content_sha256 = cyber::core::sha256_hex(out.result.body);
            return out;
        }
        FetchResult r = s.fetcher(canonical, s.opt.user_agent);
        out.fetched_at_ns = cyber::core::now_ns();
        if (r.final_url.empty()) r.final_url = canonical;

        /* Explicit redirect: gate the Location BEFORE the target is fetched.
         * A redirect that leaves the judged host is refused here, so no
         * second call can ever be made for it. */
        if (r.status >= 300 && r.status < 400 && !r.location.empty()) {
            std::string target;
            std::string reason;
            const NetRailError rerr =
                s.rails.gate_deny_redirect(canonical, r.location, target, reason);
            if (rerr != NetRailError::OK) {
                out.nodata = "NODATA:redirect-refused:" + reason + ":" + r.location;
                out.result.status = 0;
                out.result.final_url = r.location;
                s.nodata.push_back(out.nodata);
                return out;
            }
            if (hop + 1 > kMaxRedirects) {
                out.nodata = "NODATA:too-many-redirects:" + canonical;
                out.result.status = 0;
                out.result.final_url = canonical;
                s.nodata.push_back(out.nodata);
                return out;
            }
            current = target;
            continue;
        }

        /* A transport that followed a redirect (or rewrote the URL) must not
         * hand back a document from a host the gate never judged. */
        {
            const UrlParts final_parts = parse_url(r.final_url);
            if (!final_parts.valid || final_parts.host != parts.host) {
                out.nodata = "NODATA:transport-host-changed:" + parts.host + "->" +
                             (final_parts.valid ? final_parts.host
                                                : std::string("unparseable")) +
                             ":" + r.final_url;
                out.result.status = 0;
                out.result.final_url = r.final_url;
                s.nodata.push_back(out.nodata);
                return out;
            }
        }
        if (r.elapsed_ms > s.policy.fetch_timeout_ms) {
            out.nodata = "NODATA:timeout:" + canonical;
            out.result.status = 0;
            out.result.final_url = r.final_url;
            out.result.elapsed_ms = r.elapsed_ms;
            s.nodata.push_back(out.nodata);
            return out;
        }
        if (r.status == 0) {
            /* The transport never reached the network: keep the typed absence even
             * when this fetch was only a robots probe that the caller discards. */
            s.nodata.push_back("NODATA:no-network:" + canonical);
        }

        /* Size cap.  The bytes are bounded for receipt/audit, but an over-cap
         * response is incomplete: it is a typed NODATA and is never cached,
         * parsed or ingested. */
        if (r.body.size() > s.opt.max_body_bytes) {
            out.truncated = true;
            out.original_bytes = r.body.size();
            r.body.resize(s.opt.max_body_bytes);
            out.content_sha256 = cyber::core::sha256_hex(r.body);
            out.nodata = "NODATA:response-too-large:" + canonical;
            s.nodata.push_back(out.nodata);
            out.result = std::move(r);
            return out;
        }

        /* U08 airlock on the full body BEFORE it is cached, parsed as HTML,
         * scanned for links, fed to robots parsing or cut into passages. */
        if (purpose == FetchPurpose::Content && r.status != 0 && !r.body.empty()) {
            const cyber::fortress::AirlockVerdict airlock =
                cyber::fortress::screen_external_text(
                    cyber::fortress::TrustOrigin::ExternalWebFetch, r.body);
            out.content_sha256 = cyber::core::sha256_hex(r.body);
            if (airlock.quarantined) {
                out.quarantine_reason = airlock.reason;
                out.nodata = "NODATA:u08-quarantined:" + airlock.reason + ":" +
                             domain_of(r.final_url);
                s.nodata.push_back(out.nodata);
                out.result = std::move(r);
                return out;
            }
        } else {
            out.content_sha256 = cyber::core::sha256_hex(r.body);
        }

        /* Only a complete, screened body may enter the cache. */
        if (r.status != 0) s.cache.put(canonical, r);
        out.result = std::move(r);
        return out;
    }
}

RobotsVerdict check_robots(Session& s, const std::string& url, std::string& reason) {
    if (!s.opt.respect_robots) return RobotsVerdict::Allow;
    /* A URL the rails refuse (scheme, allowlist, SSRF) has no robots answer:
     * report the gate's typed reason instead of probing a forbidden host. */
    UrlParts parts;
    if (std::string gate = gate_url(s, url, &parts); !gate.empty()) {
        reason = std::move(gate);
        return RobotsVerdict::Unavailable;
    }
    const std::string host = parts.host;
    if (s.robots.find(host) == s.robots.end()) {
        /* Probe the exact origin that was judged (port and IPv6 brackets are
         * part of it); never a re-derived "scheme://host" string. */
        const std::string robots_url = parts.origin() + "/robots.txt";
        const FetchAttempt rr = fetch_url(s, robots_url, FetchPurpose::ControlMetadata);
        RobotsRules rules;
        if (!rr.nodata.empty()) {
            /* Refused before transport or timed out: no robots answer. */
            s.robots_unavailable.insert(host);
        } else if (rr.result.status == 200) {
            rules = parse_robots(rr.result.body);
        } else if (rr.result.status == 404 || rr.result.status == 410) {
            /* no robots file: allowed */
        } else if (rr.result.status == 401 || rr.result.status == 403) {
            rules.disallow_all = true;
        } else {
            s.robots_unavailable.insert(host);
        }
        s.robots[host] = rules;
    }
    if (s.robots_unavailable.count(host) != 0) {
        reason = "NODATA:robots-unavailable:" + host;
        return RobotsVerdict::Unavailable;
    }
    if (!robots_allows(s.robots[host], path_of(url))) {
        reason = "NODATA:robots-refused:" + host;
        return RobotsVerdict::Refuse;
    }
    return RobotsVerdict::Allow;
}

/* ------------------------------------------------------------- passages */

std::string normalize_passage(std::string_view text) {
    const std::vector<std::string> tokens = tokenize(text);
    std::string out;
    for (const std::string& t : tokens) {
        if (!out.empty()) out.push_back(' ');
        out += t;
    }
    return out;
}

double score_passage(const std::string& text,
                     const std::string& title,
                     const std::string& url,
                     const std::vector<std::string>& must,
                     const std::vector<std::string>& avoid,
                     const std::vector<std::string>& question_tokens) {
    const std::string lower = to_lower(text);
    const std::string title_lower = to_lower(title);

    size_t matched = 0;
    for (const std::string& t : must) {
        if (contains_ci(lower, t)) ++matched;
    }

    double score = 2.0 * static_cast<double>(matched);
    if (!must.empty()) {
        score += static_cast<double>(matched) / static_cast<double>(must.size());
    }

    size_t question_overlap = 0;
    std::set<std::string> seen;
    for (const std::string& t : question_tokens) {
        if (!seen.insert(t).second) continue;
        if (contains_ci(lower, t)) ++question_overlap;
    }
    score += 0.5 * static_cast<double>(std::min<size_t>(question_overlap, 8));

    bool title_hit = false;
    if (!must.empty()) {
        for (const std::string& t : must) {
            if (contains_ci(title_lower, t)) { title_hit = true; break; }
        }
    } else {
        for (const std::string& t : question_tokens) {
            if (contains_ci(title_lower, t)) { title_hit = true; break; }
        }
    }
    if (title_hit) score += 0.75;

    if (url.rfind("https://", 0) == 0) score += 0.20;
    const std::string host = domain_of(url);
    auto ends_with = [&host](std::string_view suffix) {
        return host.size() >= suffix.size() &&
               host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0;
    };
    if (ends_with(".org") || ends_with(".edu") || ends_with(".gov")) score += 0.10;

    if (text.size() > 240) {
        score -= std::min(0.5, static_cast<double>(text.size() - 240) * 0.002);
    }

    size_t avoid_hits = 0;
    for (const std::string& t : avoid) {
        if (contains_ci(lower, t)) ++avoid_hits;
    }
    score -= 0.5 * static_cast<double>(avoid_hits);
    return score;
}

std::string make_snippet(std::string_view block, std::string_view term) {
    const std::string lower = to_lower(block);
    size_t occ = lower.find(to_lower(term));
    if (occ == std::string::npos) occ = 0;
    const size_t start = occ > 80 ? occ - 80 : 0;
    const size_t end = std::min(block.size(), start + 160);
    std::string out = trim(block.substr(start, end - start));
    if (start > 0) out = "..." + out;
    if (end < block.size()) out += "...";
    return collapse_ws(out);
}

void collect_passages(const std::string& url,
                      const std::string& title,
                      const std::string& source_sha,
                      const std::string& query_text,
                      const std::vector<TextBlock>& blocks,
                      const WebQuery& q,
                      const WebOptions& opt,
                      std::set<std::string>& seen_passages,
                      std::vector<Passage>& out) {
    if (url.empty() || source_sha.size() != 64) return; /* no source, no passage */

    std::vector<std::string> required;
    if (!q.must_terms.empty()) {
        required = q.must_terms;
    } else {
        required = tokenize(q.question);
    }
    std::set<std::string> required_seen;
    required.erase(std::remove_if(required.begin(), required.end(),
                                  [&required_seen](const std::string& t) {
                                      return t.empty() || !required_seen.insert(to_lower(t)).second;
                                  }),
                   required.end());
    if (required.empty()) return;

    const std::vector<std::string> question_tokens = tokenize(q.question);

    for (const TextBlock& block : blocks) {
        const std::string lower = to_lower(block.text);
        size_t emitted = 0;
        size_t pos = 0;
        while (emitted < opt.max_passages_per_page && pos < block.text.size()) {
            size_t occ = std::string::npos;
            std::string matched;
            for (const std::string& term : required) {
                const size_t p = lower.find(to_lower(term), pos);
                if (p != std::string::npos && (occ == std::string::npos || p < occ)) {
                    occ = p;
                    matched = term;
                }
            }
            if (occ == std::string::npos) break;

            const size_t half = opt.passage_window / 2;
            size_t start = occ > half ? occ - half : 0;
            size_t end = std::min(block.text.size(), start + opt.passage_window);
            if (end - start < opt.passage_window && end > opt.passage_window) {
                start = end - opt.passage_window;
            }
            if (start > 0) {
                const size_t sp = block.text.find(' ', start);
                if (sp != std::string::npos && sp < occ) start = sp + 1;
            }
            if (end < block.text.size()) {
                const size_t sp = block.text.rfind(' ', end);
                if (sp != std::string::npos && sp > occ) end = sp;
            }

            std::string text = trim(block.text.substr(start, end - start));
            pos = end > occ ? end : occ + 1;
            if (text.size() < 24) continue;

            const std::string norm = normalize_passage(text);
            if (norm.empty() || !seen_passages.insert(norm).second) continue;

            Passage p;
            p.url = url;
            p.title = title;
            p.snippet = make_snippet(block.text, matched);
            p.passage = text;
            p.query = query_text;
            p.source_sha = source_sha;
            p.score = score_passage(text, title, url, q.must_terms, q.avoid_terms, question_tokens);
            out.push_back(std::move(p));
            ++emitted;
        }
    }
}

/* -------------------------------------------------------------- assembly */

void add_nodata(WebBrief& brief, std::string reason) {
    if (reason.empty()) return;
    if (std::find(brief.nodata.begin(), brief.nodata.end(), reason) == brief.nodata.end()) {
        brief.nodata.push_back(std::move(reason));
    }
}

std::string fetch_nodata(const FetchResult& r, const std::string& url) {
    /* status 0 is the transport's "no network / never fetched": a typed
     * absence, never an empty success. */
    if (r.status == 0) return "NODATA:no-network:" + url;
    if (r.status != 200) return "NODATA:http-" + std::to_string(r.status) + ":" + url;
    if (r.body.empty()) return "NODATA:empty-body:" + url;
    return {};
}

void append_field(std::string& out, std::string_view v) {
    out += std::to_string(v.size());
    out.push_back(':');
    out.append(v);
    out.push_back(';');
}

void append_field(std::string& out, double d) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.6f", d);
    append_field(out, std::string_view(buf));
}

std::string brief_digest(const WebBrief& brief) {
    std::string canon;
    append_field(canon, "web-brief-v1");
    for (const std::string& q : brief.queries_run) {
        append_field(canon, "q");
        append_field(canon, q);
    }
    for (const Passage& p : brief.passages) {
        append_field(canon, "p");
        append_field(canon, p.url);
        append_field(canon, p.title);
        append_field(canon, p.query);
        append_field(canon, p.source_sha);
        append_field(canon, p.passage);
        append_field(canon, p.score);
    }
    for (const std::string& n : brief.nodata) {
        append_field(canon, "n");
        append_field(canon, n);
    }
    return cyber::core::sha256_hex(canon);
}

WebBrief finalize_brief(WebBrief brief,
                        std::vector<Passage> passages,
                        size_t max_passages,
                        const std::map<std::string, uint64_t>& domain_calls,
                        uint64_t per_domain_delay_ms) {
    std::sort(passages.begin(), passages.end(), [](const Passage& a, const Passage& b) {
        if (a.score != b.score) return a.score > b.score;
        if (a.url != b.url) return a.url < b.url;
        if (a.source_sha != b.source_sha) return a.source_sha < b.source_sha;
        return a.passage < b.passage;
    });
    if (passages.size() > max_passages) passages.resize(max_passages);
    brief.passages = std::move(passages);
    for (const Passage& p : brief.passages) ++brief.per_domain[domain_of(p.url)];
    for (const auto& [host, calls] : domain_calls) {
        if (calls > 1) brief.next_request_delay_ms[host] = per_domain_delay_ms;
    }
    if (brief.passages.empty() && brief.nodata.empty()) {
        add_nodata(brief, "NODATA:no-passages");
    }
    brief.sha256 = brief_digest(brief);
    return brief;
}

std::vector<std::string> build_query_plan(const WebQuery& q, size_t max_queries) {
    std::vector<std::string> plan;
    std::set<std::string> seen;
    auto add = [&](std::string s) {
        s = trim(s);
        if (s.empty() || plan.size() >= max_queries) return;
        if (!seen.insert(to_lower(collapse_ws(s))).second) return;
        plan.push_back(std::move(s));
    };

    add(q.question);

    const std::string question_lower = to_lower(q.question);
    std::string extras;
    for (const std::string& t : q.must_terms) {
        if (t.empty() || question_lower.find(to_lower(t)) != std::string::npos) continue;
        if (!extras.empty()) extras.push_back(' ');
        extras += t;
    }
    if (!extras.empty()) add(q.question + " " + extras);
    if (!q.project.empty()) add(q.question + " " + q.project);

    if (plan.empty() && !q.must_terms.empty()) {
        std::string joined;
        for (const std::string& t : q.must_terms) {
            if (!joined.empty()) joined.push_back(' ');
            joined += t;
        }
        add(joined);
    }
    return plan;
}

} // namespace

/* ------------------------------------------------------------------ API */

namespace {

WebBrief research_impl(const WebQuery& query, Fetcher fetcher, const WebOptions& options,
                       const WebResearchPolicy& policy,
                       std::vector<WebFetchReceipt>* out_receipts) {
    WebBrief brief;
    if (!fetcher) {
        add_nodata(brief, "NODATA:no-fetcher");
        return finalize_brief(std::move(brief), {}, query.max_passages, {}, 0);
    }
    if (trim(query.question).empty() && query.must_terms.empty()) {
        add_nodata(brief, "NODATA:empty-question");
        return finalize_brief(std::move(brief), {}, query.max_passages, {}, 0);
    }

    const std::vector<std::string> plan = build_query_plan(query, options.max_queries);
    if (plan.empty()) {
        add_nodata(brief, "NODATA:no-query-plan");
        return finalize_brief(std::move(brief), {}, query.max_passages, {}, 0);
    }

    ResponseCache cache(options.cache_db_path);
    Session session{fetcher, options, policy, cache};

    std::vector<Passage> passages;
    std::vector<WebFetchReceipt> receipts;
    std::set<std::string> seen_urls;
    std::set<std::string> seen_passages;
    size_t result_pages = 0;

    /* Mandatory provenance receipt: claim, url, fetch_ts, content_sha256
     * (plus the explicit truncation record).  It is written for every fetch
     * that returned bytes to this module - accepted, capped or quarantined -
     * so a rejected fetch is auditable instead of invisible. */
    auto record_receipt = [&](const std::string& claim, const std::string& url,
                              const FetchAttempt& fa, const std::string& disposition) {
        WebFetchReceipt receipt;
        receipt.claim = claim;
        receipt.url = fa.result.final_url.empty() ? url : fa.result.final_url;
        receipt.fetch_ts_ns = fa.fetched_at_ns;
        receipt.content_sha256 = fa.content_sha256;
        receipt.bytes_returned = fa.result.body.size();
        receipt.original_bytes = fa.truncated ? fa.original_bytes : fa.result.body.size();
        receipt.truncated = fa.truncated;
        receipt.disposition = disposition;
        receipts.push_back(std::move(receipt));
    };

    /* One place where every returned body is judged before it can be parsed.
     * Returns true only when the body is complete and U08-clean. */
    auto accept_fetch = [&](const std::string& claim, const std::string& url,
                            const FetchAttempt& fa) -> bool {
        if (fa.truncated) {
            record_receipt(claim, url, fa, "capped");
            add_nodata(brief, fa.nodata);
            return false;
        }
        if (!fa.quarantine_reason.empty()) {
            record_receipt(claim, url, fa, "quarantined:" + fa.quarantine_reason);
            add_nodata(brief, fa.nodata);
            return false;
        }
        if (!fa.nodata.empty()) {
            add_nodata(brief, fa.nodata);
            return false;
        }
        if (const std::string nd = fetch_nodata(fa.result, url); !nd.empty()) {
            add_nodata(brief, nd);
            return false;
        }
        record_receipt(claim, url, fa, "accepted");
        return true;
    };

    /* The body reaching here is complete and U08-screened by fetch_url: it is
     * safe to parse into blocks and cut into cited passages. */
    auto ingest = [&](const std::string& url, const std::string& query_text,
                      const FetchAttempt& fa) {
        const std::string& body = fa.result.body;
        const std::string final_url =
            fa.result.final_url.empty() ? url : fa.result.final_url;
        const std::string& sha = fa.content_sha256;

        const std::string title = extract_title(body);
        const std::vector<TextBlock> blocks = html_blocks(body);
        collect_passages(final_url, title.empty() ? domain_of(final_url) : title, sha,
                         query_text, blocks, query, options, seen_passages, passages);
    };

    for (const std::string& query_text : plan) {
        if (result_pages >= query.max_results) break;
        brief.queries_run.push_back(query_text);

        const std::string search_url = expand_template(options.search_url_template, query_text);
        if (search_url.empty()) {
            add_nodata(brief, "NODATA:no-search-url");
            break;
        }

        std::string reason;
        if (check_robots(session, search_url, reason) != RobotsVerdict::Allow) {
            add_nodata(brief, reason);
            continue;
        }

        const FetchAttempt sr = fetch_url(session, search_url);
        if (!accept_fetch(query_text, search_url, sr)) continue;

        std::vector<std::string> links;
        for (const std::string& link : extract_links(sr.result.body, sr.result.final_url)) {
            if (is_http_url(link)) links.push_back(link);
        }
        std::vector<std::string> targets;
        for (const std::string& link : links) {
            if (seen_urls.insert(link).second) targets.push_back(link);
        }

        if (links.empty()) {
            /* The search URL itself returned content and no result links:
             * treat it as the document, never as a second fetch. */
            ingest(search_url, query_text, sr);
            ++result_pages;
            continue;
        }

        for (const std::string& target : targets) {
            if (result_pages >= query.max_results) break;
            if (check_robots(session, target, reason) != RobotsVerdict::Allow) {
                add_nodata(brief, reason);
                continue;
            }
            const FetchAttempt pr = fetch_url(session, target);
            if (!accept_fetch(query_text, target, pr)) continue;
            ++result_pages;
            ingest(target, query_text, pr);
        }
    }

    /* Every refusal raised below (allowlist, SSRF, scheme, timeout) is a
     * typed line in the brief, never a silent skip. */
    for (const std::string& n : session.nodata) add_nodata(brief, n);

    if (out_receipts != nullptr) *out_receipts = std::move(receipts);
    return finalize_brief(std::move(brief), std::move(passages), query.max_passages,
                          session.domain_calls, options.per_domain_delay_ms);
}

} // namespace

WebBrief research(const WebQuery& query, Fetcher fetcher, const WebOptions& options) {
    return research_impl(query, std::move(fetcher), options, WebResearchPolicy{}, nullptr);
}

WebResearchReport research_ex(const WebQuery& query, Fetcher fetcher,
                              const WebOptions& options,
                              const WebResearchPolicy& policy) {
    WebResearchReport report;
    report.brief = research_impl(query, std::move(fetcher), options, policy, &report.receipts);
    return report;
}

std::string brief_markdown(const WebBrief& brief) {
    std::ostringstream os;
    os << "# Web research brief\n\n";
    os << "- digest: `" << brief.sha256 << "`\n";
    os << "- passages: " << brief.passages.size() << "\n";
    os << "- queries run: " << brief.queries_run.size() << "\n\n";

    if (!brief.queries_run.empty()) {
        os << "## Queries\n\n";
        for (const std::string& q : brief.queries_run) os << "- `" << q << "`\n";
        os << "\n";
    }

    os << "## Ranked passages\n\n";
    if (brief.passages.empty()) {
        os << "_no passages_\n\n";
    } else {
        os << "| # | score | domain | title | url | source sha256 | passage |\n";
        os << "|---|------:|---|---|---|---|---|\n";
        size_t i = 1;
        for (const Passage& p : brief.passages) {
            char score[32];
            std::snprintf(score, sizeof(score), "%.3f", p.score);
            os << "| " << i++ << " | " << score << " | " << domain_of(p.url) << " | "
               << p.title << " | " << p.url << " | `" << p.source_sha.substr(0, 16) << "...` | "
               << p.passage << " |\n";
        }
        os << "\n";
    }

    if (!brief.per_domain.empty()) {
        os << "## Per-domain\n\n| domain | passages |\n|---|---:|\n";
        for (const auto& [host, count] : brief.per_domain) {
            os << "| " << host << " | " << count << " |\n";
        }
        os << "\n";
    }

    if (!brief.next_request_delay_ms.empty()) {
        os << "## Politeness (caller-applied, never slept in library)\n\n";
        os << "| domain | delay ms |\n|---|---:|\n";
        for (const auto& [host, ms] : brief.next_request_delay_ms) {
            os << "| " << host << " | " << ms << " |\n";
        }
        os << "\n";
    }

    os << "## NODATA\n\n";
    if (brief.nodata.empty()) {
        os << "_none_\n";
    } else {
        for (const std::string& n : brief.nodata) os << "- `" << n << "`\n";
    }
    return os.str();
}

} // namespace cyber::web
