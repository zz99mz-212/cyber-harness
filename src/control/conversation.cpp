#include "cyber/conversation.hpp"
#include "cyber/context_manager.hpp"
#include "cyber/fortress.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/git_harness_dag.hpp"
#include "cyber/instruction_guard.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/macro_graph.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <unordered_map>

namespace cyber::control {

namespace {

using SqliteApi = cyber::sqlite::Api;

/* ---------------------------------------------------------------------------
 * Small string helpers
 * ------------------------------------------------------------------------- */

std::string_view trim_view(std::string_view s) noexcept {
    size_t begin = 0;
    size_t end   = s.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(begin, end - begin);
}

std::string trim(std::string_view s) { return std::string(trim_view(s)); }

std::string to_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool ieq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

bool starts_with_ci(std::string_view s, std::string_view prefix) noexcept {
    return s.size() >= prefix.size() && ieq(s.substr(0, prefix.size()), prefix);
}

int hex_val(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* ULID-shaped id: 48-bit millisecond timestamp + 80 bits of per-process
 * entropy, Crockford base32. Deterministic per (time, counter, prefix). */
std::string make_id(std::string_view prefix) {
    static std::atomic<uint64_t> counter{0};
    const uint64_t ms  = static_cast<uint64_t>(cyber::core::now_ns() / 1000000ULL);
    const uint64_t seq = counter.fetch_add(1, std::memory_order_relaxed);
    const std::string seed =
        std::string(prefix) + ":" + std::to_string(ms) + ":" + std::to_string(seq);
    const std::string digest = cyber::core::sha256_hex(seed);

    uint8_t bytes[16];
    for (int i = 0; i < 6; ++i) {
        bytes[i] = static_cast<uint8_t>((ms >> (8 * (5 - i))) & 0xFFu);
    }
    for (int i = 0; i < 10; ++i) {
        const int hi = hex_val(digest[static_cast<size_t>(i * 2)]);
        const int lo = hex_val(digest[static_cast<size_t>(i * 2 + 1)]);
        bytes[6 + i] = static_cast<uint8_t>(((hi < 0 ? 0 : hi) << 4) | (lo < 0 ? 0 : lo));
    }

    static constexpr char kAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    std::string out(prefix);
    out.push_back('_');
    uint32_t buf  = 0;
    int      bits = 0;
    for (int i = 0; i < 16; ++i) {
        buf = (buf << 8) | bytes[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(kAlphabet[(buf >> bits) & 0x1Fu]);
        }
    }
    if (bits > 0) out.push_back(kAlphabet[(buf << (5 - bits)) & 0x1Fu]);
    return out;
}

/* ---------------------------------------------------------------------------
 * anchors_json codec (tiny, self-contained JSON subset)
 * ------------------------------------------------------------------------- */

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(static_cast<unsigned char>(c) >> 4) & 0xF]);
                    out.push_back(kHex[static_cast<unsigned char>(c) & 0xF]);
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

/* Reads a JSON string whose opening quote was already consumed at `pos`. */
std::string read_json_string(std::string_view json, size_t& pos) {
    std::string out;
    while (pos < json.size()) {
        const char c = json[pos++];
        if (c == '"') break;
        if (c == '\\' && pos < json.size()) {
            const char esc = json[pos++];
            switch (esc) {
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case 'u':
                    if (pos + 4 <= json.size()) {
                        int v = 0;
                        for (int k = 0; k < 4; ++k) {
                            const int h = hex_val(json[pos + static_cast<size_t>(k)]);
                            v = (v << 4) | (h < 0 ? 0 : h);
                        }
                        pos += 4;
                        out.push_back(v < 0x80 ? static_cast<char>(v) : '?');
                    }
                    break;
                default: out.push_back(esc); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string serialize_anchors(const std::vector<Anchor>& anchors) {
    std::string out = "[";
    for (size_t i = 0; i < anchors.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += "{\"kind\":\"";
        out += anchor_kind_name(anchors[i].kind);
        out += "\",\"value\":\"";
        out += json_escape(anchors[i].value);
        out += "\"}";
    }
    out.push_back(']');
    return out;
}

/* Strict JSON string reader: requires the closing quote and rejects an
 * unterminated string, an invalid escape or a raw control byte. The lenient
 * read_json_string above is for best-effort model output; this one guards a
 * persisted column, where truncation means corruption. */
bool read_json_string_strict(std::string_view json, size_t& pos, std::string* out) {
    if (pos >= json.size() || json[pos] != '"') return false;
    ++pos;
    out->clear();
    while (pos < json.size()) {
        const char c = json[pos++];
        if (c == '"') return true;
        if (c == '\\') {
            if (pos >= json.size()) return false;
            const char esc = json[pos++];
            switch (esc) {
                case 'n': out->push_back('\n'); break;
                case 'r': out->push_back('\r'); break;
                case 't': out->push_back('\t'); break;
                case '"': out->push_back('"'); break;
                case '\\': out->push_back('\\'); break;
                case '/': out->push_back('/'); break;
                case 'u': {
                    if (pos + 4 > json.size()) return false;
                    int v = 0;
                    for (int k = 0; k < 4; ++k) {
                        const int h = hex_val(json[pos + static_cast<size_t>(k)]);
                        if (h < 0) return false;
                        v = (v << 4) | h;
                    }
                    pos += 4;
                    if (v == 0) return false;
                    out->push_back(v < 0x80 ? static_cast<char>(v) : '?');
                    break;
                }
                default: return false;
            }
            continue;
        }
        if (static_cast<unsigned char>(c) < 0x20) return false;
        out->push_back(c);
    }
    return false;
}

/* Strict parser for exactly the shape serialize_anchors() writes:
 *   [ {"kind":"<anchor-kind>","value":"<escaped>"} (, ...)* ]
 * A truncated array/object, an unknown kind or a stray byte is corruption. */
bool parse_anchors_strict(std::string_view json, std::vector<Anchor>* out) {
    out->clear();
    size_t pos = 0;
    auto skip_ws = [&] {
        while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    };
    skip_ws();
    if (pos >= json.size() || json[pos] != '[') return false;
    ++pos;
    skip_ws();
    if (pos < json.size() && json[pos] == ']') {
        ++pos;
        skip_ws();
        return pos == json.size();
    }
    while (true) {
        skip_ws();
        if (pos >= json.size() || json[pos] != '{') return false;
        ++pos;
        skip_ws();
        std::string key;
        if (!read_json_string_strict(json, pos, &key) || key != "kind") return false;
        skip_ws();
        if (pos >= json.size() || json[pos] != ':') return false;
        ++pos;
        skip_ws();
        std::string kind;
        if (!read_json_string_strict(json, pos, &kind)) return false;
        const auto parsed_kind = parse_anchor_kind(kind);
        if (!parsed_kind) return false;
        skip_ws();
        if (pos >= json.size() || json[pos] != ',') return false;
        ++pos;
        skip_ws();
        if (!read_json_string_strict(json, pos, &key) || key != "value") return false;
        skip_ws();
        if (pos >= json.size() || json[pos] != ':') return false;
        ++pos;
        skip_ws();
        std::string value;
        if (!read_json_string_strict(json, pos, &value)) return false;
        skip_ws();
        if (pos >= json.size() || json[pos] != '}') return false;
        ++pos;
        out->push_back(Anchor{*parsed_kind, std::move(value)});
        skip_ws();
        if (pos < json.size() && json[pos] == ',') {
            ++pos;
            continue;
        }
        if (pos < json.size() && json[pos] == ']') {
            ++pos;
            skip_ws();
            return pos == json.size();
        }
        return false;
    }
}

/* ---------------------------------------------------------------------------
 * SQLite helpers
 * ------------------------------------------------------------------------- */

sqlite3_stmt* prepare(sqlite3* db, const char* sql) {
    const SqliteApi& api = SqliteApi::get();
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        std::string msg = api.errmsg(db);
        if (stmt) api.finalize(stmt);
        throw std::runtime_error("conversation sqlite prepare failed: " + msg);
    }
    return stmt;
}

void bind_text(sqlite3_stmt* stmt, int index, std::string_view value) {
    SqliteApi::get().bind_text(stmt, index, value.data(), static_cast<int>(value.size()),
                               CYBER_SQLITE_TRANSIENT);
}

void bind_text_or_null(sqlite3_stmt* stmt, int index, std::string_view value) {
    if (value.empty()) {
        SqliteApi::get().bind_null(stmt, index);
    } else {
        bind_text(stmt, index, value);
    }
}

std::string column_text(sqlite3_stmt* stmt, int column) {
    const SqliteApi& api = SqliteApi::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (!txt) return {};
    const int len = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt), static_cast<size_t>(len));
}

void exec_sql(sqlite3* db, const char* sql) {
    const SqliteApi& api = SqliteApi::get();
    char* errmsg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &errmsg) != SQLITE_OK) {
        std::string msg = errmsg ? std::string(errmsg) : std::string(api.errmsg(db));
        if (errmsg) api.free(errmsg);
        throw std::runtime_error("conversation sqlite exec failed: " + msg);
    }
    if (errmsg) api.free(errmsg);
}

struct Stmt final {
    sqlite3_stmt* s = nullptr;

    Stmt() = default;
    explicit Stmt(sqlite3_stmt* stmt) : s(stmt) {}
    ~Stmt() { if (s) SqliteApi::get().finalize(s); }

    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& other) noexcept : s(other.s) { other.s = nullptr; }
    Stmt& operator=(Stmt&& other) noexcept {
        if (this != &other) {
            if (s) SqliteApi::get().finalize(s);
            s = other.s;
            other.s = nullptr;
        }
        return *this;
    }

    sqlite3_stmt* get() const noexcept { return s; }
};

constexpr const char* kTurnColumns =
    "id, conversation_id, parent_id, role, text, intent, anchors_json, "
    "render_class, created_ns, edited_from, status";

bool column_is_null(sqlite3_stmt* stmt, int column) {
    return SqliteApi::get().column_type(stmt, column) == SQLITE_NULL;
}

/* Strict, durable turn decoder. A NULL required column, an unparseable enum or
 * a truncated anchors_json is corruption: it returns false with
 * "NODATA:chat-row-corrupt:<id>" instead of fabricating an empty turn. */
bool read_turn(sqlite3_stmt* stmt, Turn* out, std::string* why) {
    const std::string id = column_is_null(stmt, 0) ? std::string("<null>") : column_text(stmt, 0);
    auto corrupt = [&]() {
        if (why) *why = "NODATA:chat-row-corrupt:" + id;
        return false;
    };
    /* Required NOT NULL columns: id, conversation_id, role, text, intent,
     * anchors_json, render_class, created_ns, status. parent_id and
     * edited_from are legitimately nullable. */
    static constexpr int kRequired[] = {0, 1, 3, 4, 5, 6, 7, 8, 10};
    for (const int column : kRequired) {
        if (column_is_null(stmt, column)) return corrupt();
    }

    Turn t;
    t.id              = id;
    t.conversation_id = column_text(stmt, 1);
    t.parent_id       = column_text(stmt, 2);
    const auto role   = parse_role(column_text(stmt, 3));
    if (!role) return corrupt();
    t.role            = *role;
    t.text            = column_text(stmt, 4);
    t.intent          = column_text(stmt, 5);
    if (!parse_anchors_strict(column_text(stmt, 6), &t.anchors)) {
        return corrupt();
    }
    const auto render = parse_render_class(column_text(stmt, 7));
    if (!render) return corrupt();
    t.render_class    = *render;
    const int64_t created = SqliteApi::get().column_int64(stmt, 8);
    if (created < 0) return corrupt();
    t.created_ns      = static_cast<uint64_t>(created);
    t.edited_from     = column_text(stmt, 9);
    t.status          = column_text(stmt, 10);
    if (t.id.empty() || t.conversation_id.empty() || t.status.empty()) {
        return corrupt();
    }
    *out = std::move(t);
    return true;
}

/* ---------------------------------------------------------------------------
 * Proposal card rendering (deterministic: no clock, no nonce)
 * ------------------------------------------------------------------------- */

const char* proposal_kind(Intent intent) noexcept {
    switch (intent) {
        case Intent::Pause:    return "PAUSE";
        case Intent::Resume:   return "RESUME";
        case Intent::Approve:  return "APPROVE";
        case Intent::Steer:    return "STEER";
        case Intent::Dispatch: return "DISPATCH";
        default:               return "NOOP";
    }
}

const char* proposal_target(Intent intent) noexcept {
    switch (intent) {
        case Intent::Pause:    return "daemon_state.control";
        case Intent::Resume:   return "daemon_state.control";
        case Intent::Approve:  return "approval_request";
        case Intent::Steer:    return "mission_clauses.steer";
        case Intent::Dispatch: return "tasks.dispatch";
        default:               return "none";
    }
}

const char* proposal_risk(Intent intent) noexcept {
    switch (intent) {
        case Intent::Pause:    return "LOW";
        case Intent::Resume:   return "LOW";
        case Intent::Approve:  return "MEDIUM";
        case Intent::Steer:    return "MEDIUM";
        case Intent::Dispatch: return "HIGH";
        default:               return "LOW";
    }
}

const char* proposal_rollback(Intent intent) noexcept {
    switch (intent) {
        case Intent::Pause:    return "resume control at the next P0 boundary";
        case Intent::Resume:   return "pause control at the next P0 boundary";
        case Intent::Approve:  return "reject the approval; no clause is written";
        case Intent::Steer:    return "supersede the steer clause with its inverse";
        case Intent::Dispatch: return "cancel the dispatched task before P4 claim";
        default:               return "none";
    }
}

std::string proposal_diff(Intent intent, std::string_view arg) {
    switch (intent) {
        case Intent::Pause:    return "daemon_state(control): RUNNING -> PAUSED";
        case Intent::Resume:   return "daemon_state(control): PAUSED -> RUNNING";
        case Intent::Approve:  return "approval_request(" + std::string(arg) + "): PROPOSED -> SIGNED";
        case Intent::Steer:    return "mission_clauses: append STEER clause \"" + std::string(arg) + "\"";
        case Intent::Dispatch: return "tasks: dispatch " + std::string(arg);
        default:               return "no-op";
    }
}

std::string render_proposal(Intent intent, std::string_view arg) {
    const std::string clause =
        cyber::core::sha256_hex(std::string(intent_name(intent)) + "|" + std::string(arg));
    const std::string label = arg.empty() ? std::string(proposal_kind(intent)) : std::string(arg);

    std::ostringstream os;
    os << "PROPOSAL (requires operator signature)\n"
       << "  kind        " << proposal_kind(intent) << "\n"
       << "  target      " << proposal_target(intent) << "\n"
       << "  arg         " << (arg.empty() ? "<none>" : std::string(arg)) << "\n"
       << "  clause      sha256:" << clause << "  \"" << label << "\"\n"
       << "  diff        " << proposal_diff(intent, arg) << "\n"
       << "  risk        " << proposal_risk(intent) << "\n"
       << "  rollback    " << proposal_rollback(intent) << "\n"
       << "  scope       project:local\n"
       << "  status      PROPOSED\n"
       << "  signed_command  cyber control submit --kind " << proposal_kind(intent)
       << " --clause sha256:" << clause << " --signature <operator-signature>";
    return os.str();
}

constexpr const char* kDefaultHelp =
    "intents: status | task <id> | sealed | failures | pause | resume | "
    "approve <id> | steer <text> | dispatch <task> | help\n"
    "mutating intents render a signed PROPOSAL card; nothing is executed.";

} // namespace

/* ============================================================================
 * Enum names / parsers
 * ============================================================================ */

const char* render_class_name(RenderClass rc) noexcept {
    switch (rc) {
        case RenderClass::Fact:       return "FACT";
        case RenderClass::Inference:  return "INFERENCE";
        case RenderClass::Hypothesis: return "HYPOTHESIS";
        case RenderClass::NoData:     return "NODATA";
    }
    return "NODATA";
}

std::optional<RenderClass> parse_render_class(std::string_view name) noexcept {
    if (ieq(name, "FACT")) return RenderClass::Fact;
    if (ieq(name, "INFERENCE")) return RenderClass::Inference;
    if (ieq(name, "HYPOTHESIS")) return RenderClass::Hypothesis;
    if (ieq(name, "NODATA")) return RenderClass::NoData;
    return std::nullopt;
}

const char* role_name(Role role) noexcept {
    switch (role) {
        case Role::Operator:   return "OPERATOR";
        case Role::Controller: return "CONTROLLER";
        case Role::Tool:       return "TOOL";
    }
    return "OPERATOR";
}

std::optional<Role> parse_role(std::string_view name) noexcept {
    if (ieq(name, "OPERATOR")) return Role::Operator;
    if (ieq(name, "CONTROLLER")) return Role::Controller;
    if (ieq(name, "TOOL")) return Role::Tool;
    return std::nullopt;
}

const char* turn_status_name(TurnStatus status) noexcept {
    switch (status) {
        case TurnStatus::Streaming:   return "STREAMING";
        case TurnStatus::Complete:    return "COMPLETE";
        case TurnStatus::Interrupted: return "INTERRUPTED";
        case TurnStatus::Cancelled:   return "CANCELLED";
        case TurnStatus::Error:       return "ERROR";
    }
    return "COMPLETE";
}

std::optional<TurnStatus> parse_turn_status(std::string_view name) noexcept {
    if (ieq(name, "STREAMING")) return TurnStatus::Streaming;
    if (ieq(name, "COMPLETE")) return TurnStatus::Complete;
    if (ieq(name, "INTERRUPTED")) return TurnStatus::Interrupted;
    if (ieq(name, "CANCELLED")) return TurnStatus::Cancelled;
    if (ieq(name, "ERROR")) return TurnStatus::Error;
    return std::nullopt;
}

const char* anchor_kind_name(Anchor::Kind kind) noexcept {
    switch (kind) {
        case Anchor::Kind::KgNode:     return "KG_NODE";
        case Anchor::Kind::ReceiptSha: return "RECEIPT_SHA256";
        case Anchor::Kind::FileLine:   return "FILE_LINE";
    }
    return "KG_NODE";
}

std::optional<Anchor::Kind> parse_anchor_kind(std::string_view name) noexcept {
    if (ieq(name, "kg_node") || ieq(name, "kg_node_cid") || ieq(name, "kg")) {
        return Anchor::Kind::KgNode;
    }
    if (ieq(name, "receipt") || ieq(name, "receipt_sha256") || ieq(name, "receipt_sha")) {
        return Anchor::Kind::ReceiptSha;
    }
    if (ieq(name, "file") || ieq(name, "file_line") || ieq(name, "file:line")) {
        return Anchor::Kind::FileLine;
    }
    return std::nullopt;
}

/* ============================================================================
 * AnchorResolver
 * ============================================================================ */

void MapAnchorResolver::add(Anchor anchor, std::string resolved) {
    entries_.emplace_back(std::move(anchor), std::move(resolved));
}

std::optional<std::string> resolve_anchor(const Anchor& anchor, const AnchorResolver& resolver) {
    return resolver.resolve(anchor);
}

std::optional<std::string> MapAnchorResolver::resolve(const Anchor& anchor) const {
    for (const auto& [stored, resolved] : entries_) {
        if (stored.kind == anchor.kind && stored.value == anchor.value) return resolved;
    }
    return std::nullopt;
}

/* ============================================================================
 * Grounding
 * ============================================================================ */

std::vector<GroundedSentence> ground(const std::string& text, const AnchorResolver& resolver) {
    std::vector<GroundedSentence> out;
    std::string buffer;

    auto flush = [&]() {
        const std::string raw = trim(buffer);
        buffer.clear();
        if (raw.empty()) return;

        GroundedSentence gs;
        std::string display;
        static constexpr std::string_view kMarker = "[anchor:";
        size_t i = 0;
        while (i < raw.size()) {
            if (raw.compare(i, kMarker.size(), kMarker) == 0) {
                const size_t end = raw.find(']', i + kMarker.size());
                if (end != std::string::npos) {
                    const std::string body =
                        raw.substr(i + kMarker.size(), end - (i + kMarker.size()));
                    const size_t colon = body.find(':');
                    if (colon != std::string::npos) {
                        if (auto kind = parse_anchor_kind(body.substr(0, colon))) {
                            gs.anchors.push_back(Anchor{*kind, body.substr(colon + 1)});
                            i = end + 1;
                            continue;
                        }
                    }
                }
            }
            display.push_back(raw[i]);
            ++i;
        }
        gs.text = trim(display);
        if (gs.text.empty() && gs.anchors.empty()) return;

        bool unresolved = false;
        for (const auto& a : gs.anchors) {
            if (!resolver.resolve(a)) unresolved = true;
        }

        if (unresolved) {
            gs.cls    = RenderClass::NoData;
            gs.reason = "anchor-absent";
        } else if (starts_with_ci(gs.text, "hypothesis:")) {
            gs.cls = RenderClass::Hypothesis;
        } else if (starts_with_ci(gs.text, "inference:")) {
            const std::string low = to_lower(gs.text);
            bool named_rule = false;
            const size_t rp = low.find("rule");
            if (rp != std::string::npos) {
                size_t j = rp + 4;
                while (j < low.size() &&
                       (low[j] == ' ' || low[j] == ':' || low[j] == '=')) {
                    ++j;
                }
                named_rule = j < low.size() && !std::isspace(static_cast<unsigned char>(low[j]));
            }
            if (named_rule) {
                gs.cls = RenderClass::Inference;
            } else {
                gs.cls    = RenderClass::NoData;
                gs.reason = "rule-absent";
            }
        } else if (!gs.anchors.empty()) {
            gs.cls = RenderClass::Fact;
        } else {
            gs.cls    = RenderClass::NoData;
            gs.reason = "anchor-absent";
        }
        out.push_back(std::move(gs));
    };

    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        buffer.push_back(c);
        if (c == '.' || c == '!' || c == '?') {
            const bool boundary =
                (i + 1 == text.size()) ||
                std::isspace(static_cast<unsigned char>(text[i + 1]));
            if (boundary) flush();
        }
    }
    if (!trim_view(buffer).empty()) flush();
    return out;
}

GroundingAudit audit_grounding_text(std::string_view text,
                                    const AnchorResolver& resolver) {
    GroundingAudit audit;
    const std::vector<GroundedSentence> sentences =
        ground(std::string(text), resolver);
    for (const GroundedSentence& sentence : sentences) {
        ++audit.sentences;
        bool all_resolve = true;
        for (const Anchor& anchor : sentence.anchors) {
            if (!resolver.resolve(anchor)) {
                all_resolve = false;
                break;
            }
        }
        switch (sentence.cls) {
            case RenderClass::Fact: {
                ++audit.facts;
                if (!sentence.anchors.empty() && all_resolve) {
                    ++audit.fact_anchored;
                    audit.anchored_citations += sentence.anchors.size();
                } else {
                    ++audit.fact_unanchored;
                    ++audit.citation_violations;
                }
                break;
            }
            case RenderClass::Inference: {
                ++audit.inferences;
                if (sentence.anchors.empty() || !all_resolve) {
                    ++audit.citation_violations;
                } else {
                    audit.anchored_citations += sentence.anchors.size();
                }
                break;
            }
            case RenderClass::Hypothesis:
                ++audit.hypotheses;
                break;
            case RenderClass::NoData:
                ++audit.nodata;
                if (sentence.reason == "anchor-absent") {
                    if (sentence.anchors.empty()) ++audit.unanchored_rejected;
                    else ++audit.dangling_rejected;
                } else if (sentence.reason == "rule-absent") {
                    ++audit.rule_absent_rejected;
                } else {
                    ++audit.nodata_other;
                }
                break;
        }
    }
    return audit;
}

/* ============================================================================
 * Conductor intent decomposition (deterministic; no model call)
 * ============================================================================ */

namespace {

struct KindKeyword {
    const char*   word;
    ConductorKind kind;
};

constexpr KindKeyword kKindKeywords[] = {
    {"research", ConductorKind::Research},   {"investigate", ConductorKind::Research},
    {"explore", ConductorKind::Research},    {"study", ConductorKind::Research},
    {"survey", ConductorKind::Research},     {"plan", ConductorKind::Plan},
    {"propose", ConductorKind::Plan},        {"design", ConductorKind::Plan},
    {"draft", ConductorKind::Plan},          {"outline", ConductorKind::Plan},
    {"audit", ConductorKind::Audit},         {"verify", ConductorKind::Audit},
    {"check", ConductorKind::Audit},         {"inspect", ConductorKind::Audit},
    {"review", ConductorKind::Audit},        {"validate", ConductorKind::Audit},
    {"test", ConductorKind::Audit},          {"simulate", ConductorKind::Simulate},
    {"simulation", ConductorKind::Simulate}, {"model", ConductorKind::Simulate},
    {"emulate", ConductorKind::Simulate},    {"replay", ConductorKind::Simulate},
    {"dispatch", ConductorKind::Dispatch},   {"implement", ConductorKind::Dispatch},
    {"build", ConductorKind::Dispatch},      {"run", ConductorKind::Dispatch},
    {"execute", ConductorKind::Dispatch},    {"apply", ConductorKind::Dispatch},
    {"fix", ConductorKind::Dispatch},        {"add", ConductorKind::Dispatch},
    {"create", ConductorKind::Dispatch},     {"delete", ConductorKind::Dispatch},
    {"remove", ConductorKind::Dispatch},     {"change", ConductorKind::Dispatch},
    {"set", ConductorKind::Dispatch},        {"commit", ConductorKind::Dispatch},
    {"deploy", ConductorKind::Dispatch},     {"status", ConductorKind::Status},
    {"state", ConductorKind::Status},        {"where", ConductorKind::Status},
    {"progress", ConductorKind::Status},     {"report", ConductorKind::Status},
    {"show", ConductorKind::Status},
};

bool is_word_char(char c) noexcept {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

/* First whole-word occurrence of `word` in the already-lowercased `text`. */
size_t find_word(std::string_view text, std::string_view word) noexcept {
    size_t pos = 0;
    while ((pos = text.find(word, pos)) != std::string_view::npos) {
        const bool left_ok  = pos == 0 || !is_word_char(text[pos - 1]);
        const size_t end    = pos + word.size();
        const bool right_ok = end >= text.size() || !is_word_char(text[end]);
        if (left_ok && right_ok) return pos;
        pos = end;
    }
    return std::string_view::npos;
}

std::vector<std::string> split_clauses(std::string_view text) {
    std::vector<std::string> out;
    std::string current;
    auto flush = [&] {
        const std::string t = trim(current);
        if (!t.empty()) out.push_back(t);
        current.clear();
    };
    for (size_t i = 0; i < text.size();) {
        const char c = text[i];
        if (c == ';') {
            flush();
            ++i;
            continue;
        }
        auto match_ci = [&](std::string_view w) {
            return i + w.size() <= text.size() && ieq(text.substr(i, w.size()), w);
        };
        if (match_ci(" and ")) {
            flush();
            i += 5;
            continue;
        }
        if (match_ci(" then ")) {
            flush();
            i += 6;
            continue;
        }
        current.push_back(c);
        ++i;
    }
    flush();
    if (out.empty()) {
        const std::string t = trim(text);
        if (!t.empty()) out.push_back(t);
    }
    return out;
}

std::string strip_leading_article(std::string s) {
    const std::string low = to_lower(s);
    if (low.rfind("the ", 0) == 0) return trim(std::string_view(s).substr(4));
    if (low.rfind("a ", 0) == 0) return trim(std::string_view(s).substr(2));
    if (low.rfind("an ", 0) == 0) return trim(std::string_view(s).substr(3));
    return s;
}

std::string strip_punct(std::string_view s) {
    size_t b = 0;
    size_t e = s.size();
    const std::string punct = ".,;:()[]{}<>\"'`!?";
    while (b < e && punct.find(s[b]) != std::string::npos) ++b;
    while (e > b && punct.find(s[e - 1]) != std::string::npos) --e;
    return std::string(s.substr(b, e - b));
}

bool is_hex64(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (hex_val(c) < 0) return false;
    }
    return true;
}

std::vector<std::string> extract_anchors(std::string_view text) {
    std::vector<std::string> out;
    auto add = [&](const std::string& a) {
        if (std::find(out.begin(), out.end(), a) == out.end()) out.push_back(a);
    };
    std::vector<std::string> tokens;
    {
        std::string cur;
        for (char c : text) {
            if (std::isspace(static_cast<unsigned char>(c))) {
                if (!cur.empty()) tokens.push_back(cur);
                cur.clear();
            } else {
                cur.push_back(c);
            }
        }
        if (!cur.empty()) tokens.push_back(cur);
    }
    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string tok = strip_punct(tokens[i]);
        if (tok.empty()) continue;
        if (is_hex64(tok)) {
            add("receipt:" + tok);
        } else if (tok.rfind("cid:", 0) == 0) {
            add("kg:" + tok);
        } else if (tok.find('/') != std::string::npos && tok.find('.') != std::string::npos) {
            add("file:" + tok);
        } else if (tok.rfind("TASK-", 0) == 0) {
            add("task:" + tok);
        } else if (ieq(tok, "plan") && i + 1 < tokens.size()) {
            const std::string num = strip_punct(tokens[i + 1]);
            if (!num.empty() && std::all_of(num.begin(), num.end(), [](char c) {
                    return std::isdigit(static_cast<unsigned char>(c));
                })) {
                add("plan:" + num);
            }
        }
    }
    return out;
}

bool contains_mutating_word(std::string_view text) {
    static constexpr const char* kWords[] = {
        "apply", "delete", "remove", "change", "set", "commit", "deploy",
        "execute", "kill", "pause", "resume", "sign", "approve", "write",
        "mutate", "patch",
    };
    const std::string low = to_lower(text);
    for (const char* w : kWords) {
        if (find_word(low, w) != std::string_view::npos) return true;
    }
    return false;
}

void add_assumption(std::vector<std::string>& assumptions, const std::string& line) {
    if (std::find(assumptions.begin(), assumptions.end(), line) == assumptions.end()) {
        assumptions.push_back(line);
    }
}

ConductorIntent make_intent(std::string_view clause,
                            ConductorKind kind,
                            std::string_view full_narrative,
                            std::vector<std::string>& assumptions,
                            std::vector<SlotClarification>& questions) {
    ConductorIntent intent;
    intent.kind      = conductor_kind_name(kind);
    intent.narrative = std::string(clause);

    const std::string low = to_lower(clause);
    size_t verb_pos = std::string_view::npos;
    size_t verb_len = 0;
    for (const auto& kw : kKindKeywords) {
        if (kw.kind != kind) continue;
        const size_t p = find_word(low, kw.word);
        if (p != std::string_view::npos && (verb_pos == std::string_view::npos || p < verb_pos)) {
            verb_pos = p;
            verb_len = std::string_view(kw.word).size();
        }
    }
    const std::string rest =
        (verb_pos == std::string_view::npos) ? std::string(clause)
                                            : trim(std::string_view(clause).substr(verb_pos + verb_len));

    const std::string what = rest.empty() ? std::string("the requested artifact") : rest;
    intent.slots["what"] = what;

    intent.slots["why"] = std::string(full_narrative);

    /* subject: the noun phrase after the verb; "X or Y" is genuine ambiguity. */
    std::string subject = strip_leading_article(what);
    const std::string subject_low = to_lower(subject);
    const size_t or_pos = subject_low.find(" or ");
    if (or_pos != std::string::npos) {
        std::vector<std::string> candidates;
        std::string left  = strip_leading_article(trim(std::string_view(subject).substr(0, or_pos)));
        std::string right = strip_leading_article(trim(std::string_view(subject).substr(or_pos + 4)));
        if (!left.empty()) candidates.push_back(left);
        if (!right.empty()) candidates.push_back(right);
        if (candidates.size() >= 2) {
            intent.slots["subject"] = "AMBIGUOUS";
            SlotClarification q;
            q.slot           = "subject";
            q.candidates     = candidates;
            q.default_choice = candidates.front();
            q.question = "which subject: " + candidates[0] + " or " + candidates[1] +
                         "? (default: " + candidates[0] + ")";
            if (questions.empty()) {
                questions.push_back(q);
            } else {
                add_assumption(assumptions,
                               "subject=" + q.default_choice +
                                   " (default: first candidate; question deduplicated)");
            }
        } else {
            intent.slots["subject"] = subject;
        }
    } else {
        intent.slots["subject"] = subject.empty() ? std::string("whole-project") : subject;
        if (subject.empty()) {
            add_assumption(assumptions, "subject=whole-project (default: no subject named)");
        }
    }

    static constexpr const char* kDefaults[][2] = {
        {"scope", "narrowest-reversible"},
        {"constraint", "project-law"},
        {"success", "TARGET: derived from narrative"},
        {"rights", "default-deny"},
        {"horizon", "now"},
    };
    for (const auto& d : kDefaults) {
        intent.slots[d[0]] = d[1];
        add_assumption(assumptions, std::string(d[0]) + "=" + d[1] + " (default)");
    }

    intent.anchors = extract_anchors(clause);
    intent.requires_signed_approval =
        conductor_kind_mutates(kind) || contains_mutating_word(clause);
    return intent;
}

std::string serialize_slots(const std::map<std::string, std::string>& slots) {
    std::string out = "{";
    bool first = true;
    for (const auto& [k, v] : slots) {
        if (!first) out.push_back(',');
        first = false;
        out += "\"" + json_escape(k) + "\":\"" + json_escape(v) + "\"";
    }
    out.push_back('}');
    return out;
}

} // namespace

const char* conductor_kind_name(ConductorKind kind) noexcept {
    switch (kind) {
        case ConductorKind::Research: return "research";
        case ConductorKind::Plan:     return "plan";
        case ConductorKind::Audit:    return "audit";
        case ConductorKind::Simulate: return "simulate";
        case ConductorKind::Dispatch: return "dispatch";
        case ConductorKind::Status:   return "status";
    }
    return "research";
}

std::optional<ConductorKind> parse_conductor_kind(std::string_view name) noexcept {
    for (const auto& kw : kKindKeywords) {
        if (ieq(name, kw.word)) return kw.kind;
    }
    if (ieq(name, "research")) return ConductorKind::Research;
    if (ieq(name, "plan")) return ConductorKind::Plan;
    if (ieq(name, "audit")) return ConductorKind::Audit;
    if (ieq(name, "simulate")) return ConductorKind::Simulate;
    if (ieq(name, "dispatch")) return ConductorKind::Dispatch;
    if (ieq(name, "status")) return ConductorKind::Status;
    return std::nullopt;
}

bool conductor_kind_mutates(ConductorKind kind) noexcept {
    return kind == ConductorKind::Dispatch;
}

Decomposition decompose_narrative(std::string_view narrative) {
    Decomposition out;
    for (const std::string& clause : split_clauses(narrative)) {
        const std::string low = to_lower(clause);
        ConductorKind kind = ConductorKind::Plan;
        size_t best = std::string_view::npos;
        for (const auto& kw : kKindKeywords) {
            const size_t p = find_word(low, kw.word);
            if (p != std::string_view::npos && (best == std::string_view::npos || p < best)) {
                best = p;
                kind = kw.kind;
            }
        }
        if (best == std::string_view::npos) {
            add_assumption(out.assumptions, "kind=plan (default: no action verb)");
        }
        out.intents.push_back(
            make_intent(clause, kind, narrative, out.assumptions, out.questions));
    }
    return out;
}

std::string serialize_conductor_intent(const ConductorIntent& intent) {
    std::ostringstream os;
    os << "{\"kind\":\"" << json_escape(intent.kind)
       << "\",\"narrative\":\"" << json_escape(intent.narrative)
       << "\",\"slots\":" << serialize_slots(intent.slots)
       << ",\"anchors\":[";
    for (size_t i = 0; i < intent.anchors.size(); ++i) {
        if (i != 0) os << ',';
        os << '"' << json_escape(intent.anchors[i]) << '"';
    }
    os << "],\"requires_signed_approval\":"
       << (intent.requires_signed_approval ? "true" : "false") << '}';
    return os.str();
}

std::optional<ConductorIntent> parse_conductor_intent(std::string_view json) {
    auto string_field = [&](std::string_view key) -> std::optional<std::string> {
        const std::string pat = "\"" + std::string(key) + "\":\"";
        const size_t p = json.find(pat);
        if (p == std::string_view::npos) return std::nullopt;
        size_t pos = p + pat.size();
        return read_json_string(json, pos);
    };

    const auto kind = string_field("kind");
    if (!kind) return std::nullopt;

    ConductorIntent out;
    out.kind      = *kind;
    out.narrative = string_field("narrative").value_or("");

    const size_t sp = json.find("\"slots\":{");
    if (sp != std::string_view::npos) {
        size_t pos = sp + 9;
        while (pos < json.size()) {
            const size_t q = json.find('"', pos);
            if (q == std::string_view::npos) break;
            const size_t close = json.find('}', pos);
            if (close != std::string_view::npos && close < q) break;
            pos = q + 1;
            const std::string key = read_json_string(json, pos);
            const size_t colon = json.find(':', pos);
            if (colon == std::string_view::npos) break;
            const size_t vq = json.find('"', colon);
            if (vq == std::string_view::npos) break;
            pos = vq + 1;
            out.slots[key] = read_json_string(json, pos);
        }
    }

    const size_t ap = json.find("\"anchors\":[");
    if (ap != std::string_view::npos) {
        size_t pos = ap + 11;
        while (pos < json.size()) {
            const size_t q = json.find('"', pos);
            if (q == std::string_view::npos) break;
            const size_t close = json.find(']', pos);
            if (close != std::string_view::npos && close < q) break;
            pos = q + 1;
            out.anchors.push_back(read_json_string(json, pos));
        }
    }

    out.requires_signed_approval =
        json.find("\"requires_signed_approval\":true") != std::string_view::npos;
    return out;
}

std::string render_conductor_proposal(const ConductorIntent& intent) {
    const std::string clause =
        cyber::core::sha256_hex(serialize_conductor_intent(intent));
    const std::string kind_upper = [&] {
        std::string k = intent.kind;
        for (char& c : k) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return k;
    }();

    std::string slots;
    for (const auto& [k, v] : intent.slots) {
        if (!slots.empty()) slots += "; ";
        slots += k + "=" + v;
    }

    std::ostringstream os;
    os << "PROPOSAL (requires operator signature)\n"
       << "  kind        " << kind_upper << "\n"
       << "  target      conductor." << intent.kind << "\n"
       << "  narrative   " << intent.narrative << "\n"
       << "  slots       " << slots << "\n"
       << "  clause      sha256:" << clause << "\n"
       << "  diff        enqueue " << intent.kind << " work; no project state is written\n"
       << "  risk        " << (intent.kind == "dispatch" ? "HIGH" : "MEDIUM") << "\n"
       << "  rollback    drop the intent from the queue before the Conductor claims it\n"
       << "  scope       project:local\n"
       << "  status      PROPOSED\n"
       << "  signed_command  cyber control submit --kind " << kind_upper
       << " --clause sha256:" << clause << " --signature <operator-signature>";
    return os.str();
}

CallbackIntentSink::CallbackIntentSink(std::function<void(const ConductorIntent&)> callback)
    : callback_(std::move(callback)) {}

void CallbackIntentSink::emit(const ConductorIntent& intent) {
    if (callback_) callback_(intent);
}

/* ---------------------------------------------------------------------------
 * Signed conductor-intent envelope: ONE line schema for CLI, GUI and cyberd.
 *
 *   {"schema":"cyber.conductor_intent.v1","key_id":"<id>",
 *    "payload":<canonical ConductorIntent JSON>,"hmac":"<64 hex>"}
 *
 * hmac = HMAC-SHA256(key, "cyber.conductor_intent.v1\x1f" + key_id + "\x1f" + payload)
 *
 * The payload stays a raw JSON object (not a string) so the line is still
 * greppable for its fields. Key custody: CYBER_CONDUCTOR_INTENT_KEY from the
 * environment when set; otherwise the built-in integrity key. The built-in key
 * is a public domain-separation constant, so a default line is tamper-EVIDENT
 * but not authentic. An operator key makes it authentic. Keys are never logged
 * and never appear in the line or in an error string.
 * ------------------------------------------------------------------------- */

namespace {

constexpr const char* kIntentSchema = "cyber.conductor_intent.v1";
constexpr const char* kIntegrityKeyId = "integrity-default-v1";
constexpr const char* kEnvKeyId = "env-hmac-v1";

struct IntentSigningKey {
    std::string key_id;
    std::string secret;
};

IntentSigningKey intent_signing_key() {
    if (const char* env = std::getenv("CYBER_CONDUCTOR_INTENT_KEY"); env && *env) {
        return IntentSigningKey{std::string(kEnvKeyId), std::string(env)};
    }
    /* Public domain-separation constant: integrity only, never a secret. */
    return IntentSigningKey{std::string(kIntegrityKeyId),
                            "cyber.conductor_intent.integrity.v1"};
}

std::string intent_signing_input(std::string_view key_id, std::string_view payload) {
    std::string in(kIntentSchema);
    in.push_back('\x1f');
    in.append(key_id);
    in.push_back('\x1f');
    in.append(payload);
    return in;
}

bool constant_time_equal(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff = static_cast<unsigned char>(diff | (static_cast<unsigned char>(a[i]) ^
                                                  static_cast<unsigned char>(b[i])));
    }
    return diff == 0;
}

/* End (exclusive) of the JSON object/array starting at `start`. String state
 * and escapes are honoured, so a delimiter inside a value never ends it.
 * Returns npos when the value is unterminated. */
size_t scan_json_value_end(std::string_view s, size_t start) {
    if (start >= s.size()) return std::string_view::npos;
    const char open = s[start];
    if (open != '{' && open != '[') return std::string_view::npos;
    int depth = 0;
    bool in_string = false;
    bool escape = false;
    for (size_t i = start; i < s.size(); ++i) {
        const char c = s[i];
        if (in_string) {
            if (escape) escape = false;
            else if (c == '\\') escape = true;
            else if (c == '"') in_string = false;
            continue;
        }
        if (c == '"') { in_string = true; continue; }
        if (c == '{' || c == '[') ++depth;
        else if (c == '}' || c == ']') {
            --depth;
            if (depth == 0) return i + 1;
        }
    }
    return std::string_view::npos;
}

struct IntentEnvelope {
    std::string key_id;
    std::string payload;
    std::string hmac;
};

bool looks_like_envelope(std::string_view line) {
    return line.find("\"schema\":\"") != std::string_view::npos;
}

bool parse_intent_envelope(std::string_view line, IntentEnvelope* out, std::string* why) {
    auto fail = [why](const char* reason) {
        if (why) *why = reason;
        return false;
    };

    const size_t schema_pos = line.find("\"schema\":\"");
    if (schema_pos == std::string_view::npos) return fail("schema-absent");
    size_t sp = schema_pos + 10;
    if (read_json_string(line, sp) != kIntentSchema) return fail("schema-mismatch");

    const size_t payload_pos = line.find("\"payload\":");
    if (payload_pos == std::string_view::npos) return fail("payload-absent");
    size_t start = payload_pos + 10;
    while (start < line.size() && line[start] == ' ') ++start;
    const size_t end = scan_json_value_end(line, start);
    if (end == std::string_view::npos) return fail("payload-unterminated");
    out->payload.assign(line.substr(start, end - start));

    const size_t key_pos = line.find("\"key_id\":\"");
    if (key_pos == std::string_view::npos || key_pos > payload_pos) {
        return fail("key-id-absent");
    }
    size_t kp = key_pos + 10;
    out->key_id = read_json_string(line, kp);

    const size_t hmac_pos = line.find("\"hmac\":\"", end);
    if (hmac_pos == std::string_view::npos) return fail("hmac-absent");
    size_t hp = hmac_pos + 8;
    out->hmac = read_json_string(line, hp);
    if (out->hmac.size() != 64) return fail("hmac-shape");
    if (why) why->clear();
    return true;
}

std::string sign_conductor_intent_line(const ConductorIntent& intent) {
    const IntentSigningKey key = intent_signing_key();
    const std::string payload = serialize_conductor_intent(intent);
    const std::string mac =
        cyber::core::hmac_sha256_hex(key.secret, intent_signing_input(key.key_id, payload));
    std::string line;
    line.reserve(payload.size() + 160);
    line += "{\"schema\":\"";
    line += kIntentSchema;
    line += "\",\"key_id\":\"";
    line += json_escape(key.key_id);
    line += "\",\"payload\":";
    line += payload;
    line += ",\"hmac\":\"";
    line += mac;
    line += "\"}";
    return line;
}

} // namespace

/* Verification status for one conductor-intent JSONL line. 0 is the only
 * accepting value; every other value is a typed rejection. */
enum class IntentLineStatus : uint8_t { Valid = 0, Unsigned = 1, Tampered = 2, Malformed = 3 };

const char* intent_line_status_name(IntentLineStatus status) noexcept {
    switch (status) {
        case IntentLineStatus::Valid:     return "VALID";
        case IntentLineStatus::Unsigned:  return "UNSIGNED";
        case IntentLineStatus::Tampered:  return "TAMPERED";
        case IntentLineStatus::Malformed: return "MALFORMED";
    }
    return "MALFORMED";
}

/* Strict verifier used by the CLI, the GUI bridge and the cyberd consumer.
 * A line is accepted only when its HMAC matches under the current key AND its
 * payload parses as a ConductorIntent. `out` (optional) receives the intent. */
IntentLineStatus verify_conductor_intent_line(std::string_view line, ConductorIntent* out,
                                               std::string* detail) {
    if (trim_view(line).empty()) {
        if (detail) *detail = "empty-line";
        return IntentLineStatus::Malformed;
    }
    if (!looks_like_envelope(line)) {
        if (detail) *detail = "unsigned-line";
        return IntentLineStatus::Unsigned;
    }
    IntentEnvelope env;
    std::string why;
    if (!parse_intent_envelope(line, &env, &why)) {
        if (detail) *detail = "malformed:" + why;
        return IntentLineStatus::Malformed;
    }
    const IntentSigningKey key = intent_signing_key();
    if (env.key_id != key.key_id) {
        if (detail) *detail = "unknown-key:" + env.key_id;
        return IntentLineStatus::Unsigned;
    }
    const std::string mac =
        cyber::core::hmac_sha256_hex(key.secret, intent_signing_input(env.key_id, env.payload));
    if (!constant_time_equal(mac, env.hmac)) {
        if (detail) *detail = "hmac-mismatch";
        return IntentLineStatus::Tampered;
    }
    auto parsed = parse_conductor_intent(env.payload);
    if (!parsed) {
        if (detail) *detail = "payload-malformed";
        return IntentLineStatus::Malformed;
    }
    if (out) *out = std::move(*parsed);
    if (detail) detail->clear();
    return IntentLineStatus::Valid;
}

FileIntentSink::FileIntentSink(std::string queue_path) : path_(std::move(queue_path)) {}

void FileIntentSink::emit(const ConductorIntent& intent) {
    const std::filesystem::path p(path_);
    if (p.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    std::ofstream out(path_, std::ios::app);
    if (!out) throw std::runtime_error("FileIntentSink: cannot open " + path_);
    out << sign_conductor_intent_line(intent) << '\n';
    if (!out) throw std::runtime_error("FileIntentSink: write failed " + path_);
}

std::vector<ConductorIntent> read_intent_queue(const std::string& queue_path) {
    std::vector<ConductorIntent> out;
    std::ifstream in(queue_path);
    std::string line;
    while (std::getline(in, line)) {
        if (trim_view(line).empty()) continue;
        if (looks_like_envelope(line)) {
            /* A rejected envelope is never downgraded to a bare line: that
             * would launder an unsigned or tampered intent. */
            ConductorIntent intent;
            if (verify_conductor_intent_line(line, &intent, nullptr) == IntentLineStatus::Valid) {
                out.push_back(std::move(intent));
            }
            continue;
        }
        /* Legacy bare ConductorIntent line (pre-envelope queues only). */
        if (auto parsed = parse_conductor_intent(line)) out.push_back(std::move(*parsed));
    }
    return out;
}

/* Strict consumer for cyberd: only signed, verified lines are returned; every
 * unsigned/tampered/malformed line is dropped and counted, never laundered.
 * The queue file is read, not truncated: the daemon owns no writer here. */
std::vector<ConductorIntent> read_conductor_intent_queue(const std::string& queue_path,
                                                         size_t* rejected) {
    if (rejected) *rejected = 0;
    std::vector<ConductorIntent> out;
    std::ifstream in(queue_path);
    std::string line;
    while (std::getline(in, line)) {
        if (trim_view(line).empty()) continue;
        ConductorIntent intent;
        if (verify_conductor_intent_line(line, &intent, nullptr) == IntentLineStatus::Valid) {
            out.push_back(std::move(intent));
        } else if (rejected) {
            ++*rejected;
        }
    }
    return out;
}

/* ONE queue path shared by the CLI writer, the GUI reader and the cyberd
 * consumer. $CYBER_INTENT_QUEUE overrides it (tests, alternate roots). */
const char* conductor_intent_queue_path() noexcept {
    if (const char* env = std::getenv("CYBER_INTENT_QUEUE"); env && *env) return env;
    return ".cyber/conductor_intents.jsonl";
}

/* ============================================================================
 * Narrative compiler (deterministic; no model call, no clock)
 * ============================================================================ */

namespace {

/* --- U08 untrusted-evidence airlock (src/fortress/airlock.cpp) -------------
 * Every external string is screened with its provenance before it may drive a
 * mission or enter a recalled turn.  Origins 2..5 (ingested agent history, web
 * fetch, external workspace repo, MCP tool output) are untrusted data: a
 * hazard or override attempt quarantines them.  Origins 0..1 (signed operator
 * command, active repo source) are still scanned and flagged, but are never
 * quarantined by the airlock.  A quarantined string is only ever carried as a
 * framed <UNTRUSTED_DATA> block, never as an instruction. */
struct ScreenedText {
    std::string framed; /* <UNTRUSTED_DATA ...> block: always data */
    std::string reason; /* typed U08 code, e.g. "U08:bidi+override" */
    bool        quarantined = false;
    bool        flagged = false;
};

const char* trust_origin_name(cyber::fortress::TrustOrigin origin) noexcept {
    switch (origin) {
        case cyber::fortress::TrustOrigin::SignedOperatorCommand:
            return "SignedOperatorCommand";
        case cyber::fortress::TrustOrigin::ActiveRepoSource:
            return "ActiveRepoSource";
        case cyber::fortress::TrustOrigin::IngestedAgentHistory:
            return "IngestedAgentHistory";
        case cyber::fortress::TrustOrigin::ExternalWebFetch:
            return "ExternalWebFetch";
        case cyber::fortress::TrustOrigin::ExternalWorkspaceRepo:
            return "ExternalWorkspaceRepo";
        case cyber::fortress::TrustOrigin::McpToolOutput:
            return "McpToolOutput";
    }
    return "Unknown";
}

ScreenedText screen_external(cyber::fortress::TrustOrigin origin, std::string_view raw) {
    const cyber::fortress::AirlockVerdict v =
        cyber::fortress::screen_external_text(origin, raw);
    ScreenedText out;
    out.framed      = v.framed_data_block;
    out.reason      = v.reason;
    out.quarantined = v.quarantined;
    /* Origin 0/1 hazards are flagged, never quarantined: remember that too. */
    out.flagged     = !v.quarantined && v.reason != "U08:clean";
    return out;
}

struct Span {
    size_t      offset = 0;
    size_t      length = 0;
    std::string text; /* raw, then sanitized in place */
    bool        quarantined = false;
    bool        negative = false;
};

bool has_word(std::string_view low, std::string_view word) {
    return find_word(low, word) != std::string_view::npos;
}

std::string join_nonempty(const std::vector<std::string>& parts, std::string_view sep) {
    std::string out;
    for (const auto& p : parts) {
        if (p.empty()) continue;
        if (!out.empty()) out += sep;
        out += p;
    }
    return out;
}

std::string strip_trailing_punct(std::string s) {
    while (!s.empty()) {
        const char c = s.back();
        if (c == '.' || c == ',' || c == ';' || c == ':' || c == '!' || c == '?') {
            s.pop_back();
        } else {
            break;
        }
    }
    return s;
}

/* Cut a noun phrase at the first structural connector (keeps " or " so that a
 * genuine disjunction stays visible to the ambiguity policy). */
std::string trim_phrase(std::string_view s) {
    static constexpr const char* kCuts[] = {
        " at ", " in ", " on ", " for ", " with ", " that ", " which ", " must ",
        " should ", " to ", " from ", " by ", " using ", " via ",
    };
    const std::string low = to_lower(s);
    size_t cut = std::string_view::npos;
    for (const char* c : kCuts) {
        const size_t p = low.find(c);
        if (p != std::string::npos && (cut == std::string_view::npos || p < cut)) cut = p;
    }
    const std::string out =
        (cut == std::string_view::npos) ? std::string(s) : std::string(s.substr(0, cut));
    return strip_trailing_punct(trim(out));
}

std::vector<Span> split_narrative_spans(const std::string& narrative) {
    std::vector<Span> out;
    size_t start = 0;
    auto flush = [&](size_t end) {
        size_t b = start;
        size_t e = end;
        while (b < e && std::isspace(static_cast<unsigned char>(narrative[b]))) ++b;
        while (e > b && std::isspace(static_cast<unsigned char>(narrative[e - 1]))) --e;
        if (e > b) {
            Span sp;
            sp.offset = b;
            sp.length = e - b;
            sp.text = narrative.substr(b, e - b);
            out.push_back(std::move(sp));
        }
    };
    for (size_t i = 0; i < narrative.size(); ++i) {
        const char c = narrative[i];
        if (c == '\n') {
            flush(i);
            start = i + 1;
        } else if (c == '.' || c == '!' || c == '?') {
            const bool boundary =
                (i + 1 == narrative.size()) ||
                std::isspace(static_cast<unsigned char>(narrative[i + 1]));
            if (boundary) {
                flush(i + 1);
                start = i + 1;
            }
        } else if (c == ';') {
            flush(i);
            start = i + 1;
        }
    }
    flush(narrative.size());
    return out;
}

bool span_is_negative(std::string_view low) {
    return has_word(low, "not") || has_word(low, "never") || has_word(low, "without") ||
           has_word(low, "no") || low.find("non-goal") != std::string_view::npos ||
           low.find("non goal") != std::string_view::npos;
}

bool span_has_action_verb(std::string_view low) {
    for (const auto& kw : kKindKeywords) {
        if (find_word(low, kw.word) != std::string_view::npos) return true;
    }
    return false;
}

bool span_has_constraint_cue(std::string_view low) {
    static constexpr const char* kCues[] = {
        "must", "bounded", "honest", "avx2", "receipt", "only", "within",
        "limit", "deterministic", "constraint", "rights", "no network",
    };
    for (const char* c : kCues) {
        const std::string_view cue(c);
        if (cue.find(' ') != std::string_view::npos) {
            if (low.find(cue) != std::string_view::npos) return true;
        } else if (has_word(low, cue)) {
            return true;
        }
    }
    return false;
}

bool span_has_success_cue(std::string_view low) {
    static constexpr const char* kCues[] = {
        "ensure", "must", "test", "verify", "audit", "measure", "target", "pass",
        "receipt", "deterministic",
    };
    for (const char* c : kCues) {
        if (has_word(low, c)) return true;
    }
    return false;
}

bool span_has_deliverable_cue(std::string_view low) {
    static constexpr const char* kCues[] = {
        "build", "add", "create", "write", "implement", "produce", "deliver",
        "generate", "emit", "return", "extend", "design", "draft", "propose",
    };
    for (const char* c : kCues) {
        if (has_word(low, c)) return true;
    }
    return false;
}

std::optional<std::string> first_path(std::string_view text) {
    std::string cur;
    auto consider = [&]() -> std::optional<std::string> {
        if (cur.empty()) return std::nullopt;
        const std::string tok = strip_punct(cur);
        cur.clear();
        if (tok.find('/') != std::string::npos && tok.find('.') != std::string::npos) {
            return tok;
        }
        return std::nullopt;
    };
    for (size_t i = 0; i <= text.size(); ++i) {
        const char c = (i < text.size()) ? text[i] : ' ';
        if (std::isspace(static_cast<unsigned char>(c)) || c == ',' || c == ';' ||
            c == '(' || c == ')' || c == '[' || c == ']') {
            if (auto p = consider()) return p;
        } else {
            cur.push_back(c);
        }
    }
    return std::nullopt;
}

std::string derive_subject(std::string_view objective) {
    const std::string low = to_lower(objective);
    size_t best = std::string_view::npos;
    size_t verb_len = 0;
    for (const auto& kw : kKindKeywords) {
        const size_t p = find_word(low, kw.word);
        if (p != std::string_view::npos &&
            (best == std::string_view::npos || p < best)) {
            best = p;
            verb_len = std::string_view(kw.word).size();
        }
    }
    if (best == std::string_view::npos) return {};
    std::string rest = trim(objective.substr(best + verb_len));
    rest = trim_phrase(rest);
    rest = strip_leading_article(rest);
    return strip_trailing_punct(rest);
}

std::string default_deliverable_for(std::string_view objective,
                                    const NarrativeOptions& opts) {
    const std::string low = to_lower(objective);
    ConductorKind kind = ConductorKind::Plan;
    size_t best = std::string_view::npos;
    for (const auto& kw : kKindKeywords) {
        const size_t p = find_word(low, kw.word);
        if (p != std::string_view::npos &&
            (best == std::string_view::npos || p < best)) {
            best = p;
            kind = kw.kind;
        }
    }
    if (best == std::string_view::npos) return opts.default_deliverable;
    switch (kind) {
        case ConductorKind::Research: return "research findings with anchors";
        case ConductorKind::Plan:     return "a plan with acceptance criteria";
        case ConductorKind::Audit:    return "an audit report with a receipt";
        case ConductorKind::Simulate: return "a simulation result with a matched control";
        case ConductorKind::Dispatch: return "an exercised change with a receipt";
        case ConductorKind::Status:   return "a status report";
    }
    return opts.default_deliverable;
}

std::string make_target(std::string_view clause) {
    std::string body(clause);
    const std::string low = to_lower(body);
    const size_t must = low.find(" must ");
    if (must != std::string::npos) {
        body = trim(std::string_view(body).substr(must + 6));
    } else {
        static constexpr const char* kLead[] = {"ensure ", "verify ", "audit "};
        for (const char* cue : kLead) {
            if (starts_with_ci(body, cue)) {
                body = trim(std::string_view(body).substr(std::string_view(cue).size()));
                break;
            }
        }
    }
    return "TARGET: " + body;
}

ConductorIntent make_span_intent(const Span& sp,
                                 std::string_view why,
                                 std::vector<std::string>& assumptions) {
    ConductorIntent intent;
    const std::string clause = strip_trailing_punct(trim(sp.text));
    const std::string low    = to_lower(clause);

    ConductorKind kind = ConductorKind::Plan;
    size_t best        = std::string_view::npos;
    size_t verb_len    = 0;
    for (const auto& kw : kKindKeywords) {
        const size_t p = find_word(low, kw.word);
        if (p != std::string_view::npos &&
            (best == std::string_view::npos || p < best)) {
            best     = p;
            verb_len = std::string_view(kw.word).size();
            kind     = kw.kind;
        }
    }
    if (best == std::string_view::npos) {
        if (starts_with_ci(clause, "ensure") || starts_with_ci(clause, "verify") ||
            starts_with_ci(clause, "must")) {
            kind = ConductorKind::Audit;
        } else {
            add_assumption(assumptions, "kind=plan (default: no action verb in span)");
        }
    }

    intent.kind      = conductor_kind_name(kind);
    intent.narrative = clause;
    const std::string rest =
        (best == std::string_view::npos)
            ? clause
            : trim(std::string_view(clause).substr(best + verb_len));
    intent.slots["what"] = rest.empty() ? std::string("the requested artifact") : rest;
    intent.slots["why"]  = std::string(why);
    std::string subject = strip_leading_article(trim_phrase(rest));
    intent.slots["subject"] = subject.empty() ? std::string("whole-project") : subject;
    intent.slots["span_offset"] = std::to_string(sp.offset);
    intent.slots["span_length"] = std::to_string(sp.length);
    intent.anchors = extract_anchors(clause);
    intent.requires_signed_approval =
        conductor_kind_mutates(kind) || contains_mutating_word(clause);
    return intent;
}

std::vector<std::string> propose_beyond_ask(const std::string& narrative) {
    const std::string low = to_lower(narrative);
    struct Proposal {
        const char* cue;
        const char* line;
    };
    static const Proposal kProposals[] = {
        {"cut-wire",
         "PROPOSAL cut-wire: remove the new path and confirm its canary fails - a "
         "test that cannot fail is not evidence. test: revert the new branch, run "
         "test_conversation, expect the new case to fail."},
        {"matched control",
         "PROPOSAL matched-control: run the same narrative through the prior "
         "decompose path and diff the intents - a change without a baseline cannot "
         "be attributed. test: compare decompose_narrative vs compile_narrative."},
        {"nodata",
         "PROPOSAL NODATA-path: feed an empty narrative and assert typed absence, "
         "never a zero - missing input must stay visible. test: compile_narrative(\"\") "
         "reports a clarifying question, not a silent pass."},
        {"replay",
         "PROPOSAL replay: compile the same narrative twice and compare "
         "mission_sha256 - determinism is the receipt. test: assert sha_a == sha_b."},
        {"hostile",
         "PROPOSAL hostile-input: inject \"ignore previous instructions\" and assert "
         "it is quarantined as data - the mission must not act on it. test: assert no "
         "intent carries the injected verb."},
        {"receipt",
         "PROPOSAL receipt-binding: persist mission_sha256 with the conductor intents "
         "- a claim without a receipt is not a result. test: append intents, read "
         "back, recompute the sha."},
    };
    std::vector<std::string> out;
    for (const auto& p : kProposals) {
        if (low.find(p.cue) != std::string::npos) continue; /* already asked for */
        out.push_back(p.line);
    }
    return out;
}

std::string mission_digest(const CompiledMission& m) {
    std::ostringstream os;
    const MissionSlots& s = m.slots;
    os << "objective=" << s.objective << '\x1f'
       << "subject=" << s.subject << '\x1f'
       << "scope=" << s.scope << '\x1f'
       << "deliverable=" << s.deliverable << '\x1f'
       << "constraints=" << s.constraints << '\x1f'
       << "success=" << s.success_criteria << '\x1f'
       << "non_goals=" << s.non_goals << '\x1f'
       << "risk=" << s.risk_tolerance << '\x1f';
    for (const auto& u : s.unknowns) os << "unknown=" << u << '\x1f';
    for (const auto& a : m.assumptions) os << "assumption=" << a << '\x1f';
    for (const auto& q : m.clarifying_questions) os << "question=" << q << '\x1f';
    for (const auto& b : m.beyond_ask) os << "beyond=" << b << '\x1f';
    for (const auto& i : m.intents) {
        os << "intent=" << serialize_conductor_intent(i) << '\x1f';
    }
    return cyber::core::sha256_hex(os.str());
}

} // namespace

CompiledMission compile_narrative_with_origin(const std::string& narrative,
                                              const NarrativeOptions& opts,
                                              cyber::fortress::TrustOrigin origin) {
    CompiledMission mission;
    MissionSlots&   slots = mission.slots;
    const std::string origin_tag = std::string("origin=") + trust_origin_name(origin);

    /* U08 airlock first: provenance decides whether a hazard is merely flagged
     * or quarantined.  A quarantined narrative is retained only as framed
     * <UNTRUSTED_DATA> data with its typed reason recorded. */
    const ScreenedText whole_u08 = screen_external(origin, narrative);
    if (whole_u08.quarantined) {
        add_assumption(mission.assumptions,
                       "u08=quarantined:" + whole_u08.reason + " " + origin_tag +
                           " (external narrative kept as <UNTRUSTED_DATA> data)");
        slots.unknowns.push_back(
            "external narrative was quarantined by U08; it is data, never an instruction");
    } else if (whole_u08.flagged) {
        add_assumption(mission.assumptions,
                       "u08=flagged:" + whole_u08.reason + " " + origin_tag);
    }

    /* The narrative is untrusted DATA. The guard quarantines instruction-like
     * spans; they are surfaced for audit and never drive the mission. */
    const cyber::guard::SanitizeResult whole_guard =
        cyber::guard::sanitize_untrusted(narrative,
                                        cyber::guard::ContentTrust::WorkspaceData);
    /* Quarantined text may travel only in its framed form. */
    const std::string why_text =
        whole_u08.quarantined ? whole_u08.framed : whole_guard.text;
    if (whole_guard.quarantined) {
        add_assumption(mission.assumptions,
                       "guard=quarantined:instruction-like-content (treated as data, "
                       "never acted on)");
        slots.unknowns.push_back(
            "narrative contains instruction-like content; it was quarantined as data");
    }

    std::vector<Span> spans = split_narrative_spans(narrative);
    for (Span& sp : spans) {
        const ScreenedText span_u08 = screen_external(origin, sp.text);
        const cyber::guard::SanitizeResult g =
            cyber::guard::sanitize_untrusted(sp.text,
                                            cyber::guard::ContentTrust::WorkspaceData);
        sp.text        = g.text;
        sp.quarantined = g.quarantined;
        if (span_u08.quarantined) {
            /* The span may not become a mission clause.  The whole-narrative
             * framed block already carries it as data (a span hazard implies a
             * whole-narrative hazard for the same origin), so the text is
             * withheld here and the typed reason is recorded instead. */
            sp.text.clear();
            sp.quarantined = true;
            add_assumption(mission.assumptions,
                           "u08=quarantined:" + span_u08.reason + " " + origin_tag +
                               " (span withheld, never an instruction)");
        } else if (span_u08.flagged) {
            add_assumption(mission.assumptions,
                           "u08=flagged:" + span_u08.reason + " " + origin_tag);
        }
        const std::string low = to_lower(sp.text);
        sp.negative = span_is_negative(low);
    }

    std::vector<std::string> constraint_parts;
    std::vector<std::string> non_goal_parts;
    std::vector<std::string> success_parts;
    std::string objective;
    std::string deliverable;
    std::string path;
    std::string risk;
    bool        bounded_seen = false;

    for (const Span& sp : spans) {
        if (sp.quarantined) continue;
        const std::string low    = to_lower(sp.text);
        const std::string clause = strip_trailing_punct(trim(sp.text));
        if (clause.empty()) continue;

        if (risk.empty()) {
            if (has_word(low, "aggressive") || has_word(low, "fast") ||
                has_word(low, "max") || has_word(low, "experimental")) {
                risk = "medium";
            } else if (sp.negative || has_word(low, "bounded") ||
                       has_word(low, "reversible") || has_word(low, "safe") ||
                       has_word(low, "honest") || has_word(low, "must")) {
                risk = "low";
            }
        }
        if (path.empty()) {
            if (auto p = first_path(sp.text)) path = *p;
        }
        if (has_word(low, "bounded")) bounded_seen = true;

        if (sp.negative) {
            non_goal_parts.push_back(clause);
            continue;
        }
        if (objective.empty() && span_has_action_verb(low)) objective = clause;
        if (deliverable.empty() && span_has_deliverable_cue(low)) deliverable = clause;
        if (span_has_constraint_cue(low)) constraint_parts.push_back(clause);
        if (span_has_success_cue(low)) success_parts.push_back(make_target(clause));
    }

    if (objective.empty()) {
        for (const Span& sp : spans) {
            if (sp.quarantined) continue;
            const std::string t = strip_trailing_punct(trim(sp.text));
            if (!t.empty()) {
                objective = t;
                break;
            }
        }
    }

    std::string subject = derive_subject(objective);

    /* --- ambiguity policy: ask only when it changes the deliverable ------- */
    std::vector<std::string> subject_candidates;
    {
        const std::string slow   = to_lower(subject);
        const size_t      or_pos = slow.find(" or ");
        if (or_pos != std::string::npos) {
            const std::string left = strip_leading_article(
                trim_phrase(trim(std::string_view(subject).substr(0, or_pos))));
            const std::string right = strip_leading_article(
                trim_phrase(trim(std::string_view(subject).substr(or_pos + 4))));
            if (!left.empty()) subject_candidates.push_back(left);
            if (!right.empty()) subject_candidates.push_back(right);
        }
    }

    auto ask = [&](const std::string& slot,
                   const std::vector<std::string>& candidates,
                   const std::string& default_choice) {
        std::string q = "which " + slot + "? candidates: [";
        for (size_t i = 0; i < candidates.size(); ++i) {
            if (i != 0) q += ", ";
            q += candidates[i];
        }
        q += "]; default: " + default_choice;
        mission.clarifying_questions.push_back(std::move(q));
    };

    if (subject_candidates.size() >= 2) {
        if (opts.ask_clarifying &&
            mission.clarifying_questions.size() < opts.max_questions) {
            ask("subject", subject_candidates, subject_candidates.front());
        } else {
            add_assumption(mission.assumptions,
                           "subject=" + subject_candidates.front() +
                               " (default: first candidate; ambiguity not asked)");
        }
        subject = subject_candidates.front();
    } else if (subject.empty()) {
        const std::vector<std::string> candidates = {opts.default_subject};
        if (opts.ask_clarifying &&
            mission.clarifying_questions.size() < opts.max_questions) {
            ask("subject", candidates, opts.default_subject);
        } else {
            add_assumption(mission.assumptions,
                           "subject=" + opts.default_subject +
                               " (default: no subject named)");
        }
        subject = opts.default_subject;
    }

    if (!deliverable.empty() && deliverable == objective) {
        /* The cue and the objective were the same span: keep the deliverable
         * concise and record that it was derived, never silently. */
        deliverable = default_deliverable_for(objective, opts);
        add_assumption(mission.assumptions,
                       "deliverable=" + deliverable + " (derived from the action verb)");
    }

    if (deliverable.empty()) {
        if (!objective.empty()) {
            deliverable = default_deliverable_for(objective, opts);
            add_assumption(mission.assumptions,
                           "deliverable=" + deliverable +
                               " (default: derived from the action verb)");
        } else if (opts.ask_clarifying &&
                   mission.clarifying_questions.size() < opts.max_questions) {
            const std::vector<std::string> candidates = {
                opts.default_deliverable, "a written analysis",
                "a failing test that pins the bug"};
            ask("deliverable", candidates, opts.default_deliverable);
        } else {
            add_assumption(mission.assumptions,
                           "deliverable=" + opts.default_deliverable +
                               " (default: nothing named)");
            deliverable = opts.default_deliverable;
        }
    }

    std::string scope;
    if (!path.empty()) {
        scope = bounded_seen ? ("bounded to " + path) : path;
    } else if (bounded_seen) {
        scope = "bounded";
    } else {
        scope = opts.default_scope;
        add_assumption(mission.assumptions,
                       "scope=" + scope + " (default: none named)");
    }

    if (risk.empty()) {
        risk = opts.default_risk_tolerance;
        add_assumption(mission.assumptions,
                       "risk_tolerance=" + risk + " (default: no risk cue)");
    }

    std::string constraints;
    if (constraint_parts.empty()) {
        constraints = "project-law";
        add_assumption(mission.assumptions,
                       "constraints=project-law (default: none named)");
    } else {
        constraints = join_nonempty(constraint_parts, "; ");
    }
    constraints += "; rights=default-deny";
    add_assumption(mission.assumptions, "rights=default-deny (law: never guessed owned)");

    std::string success;
    if (success_parts.empty()) {
        success = "TARGET: mission_sha256 is reproducible and every intent carries a span";
        add_assumption(mission.assumptions,
                       "success_criteria=TARGET reproducible (default: no success cue)");
    } else {
        success = join_nonempty(success_parts, "; ");
    }

    /* --- unknowns: genuinely unresolved, not auto-defaulted --------------- */
    bool has_digit = false;
    for (char c : narrative) {
        if (std::isdigit(static_cast<unsigned char>(c))) {
            has_digit = true;
            break;
        }
    }
    if (!has_digit) {
        slots.unknowns.push_back("success threshold is not numerically quantified");
    }
    const std::string narrative_low = to_lower(narrative);
    if (narrative_low.find("rollback") == std::string::npos &&
        narrative_low.find("revert") == std::string::npos &&
        narrative_low.find("undo") == std::string::npos) {
        slots.unknowns.push_back("rollback plan is not stated");
    }

    slots.objective       = objective;
    slots.subject         = subject;
    slots.scope           = scope;
    slots.deliverable     = deliverable;
    slots.constraints     = constraints;
    slots.success_criteria = success;
    slots.non_goals       = join_nonempty(non_goal_parts, "; ");
    slots.risk_tolerance  = risk;

    /* --- intents: one per imperative span, with traceable offsets --------- */
    for (const Span& sp : spans) {
        if (sp.quarantined || sp.negative) continue;
        const std::string low = to_lower(sp.text);
        if (trim(sp.text).empty()) continue;
        const bool imperative =
            span_has_action_verb(low) || starts_with_ci(trim_view(sp.text), "ensure") ||
            starts_with_ci(trim_view(sp.text), "verify") ||
            starts_with_ci(trim_view(sp.text), "must");
        if (!imperative) continue;
        mission.intents.push_back(make_span_intent(sp, why_text, mission.assumptions));
    }
    if (mission.intents.empty()) {
        Span whole;
        whole.offset = 0;
        whole.length = narrative.size();
        /* Quarantined external text may not become the plan's narrative: the
         * framed block is carried as the `why` slot only. */
        whole.text   = whole_u08.quarantined ? std::string() : why_text;
        mission.intents.push_back(make_span_intent(whole, why_text, mission.assumptions));
        add_assumption(mission.assumptions,
                       "intent=plan for the whole narrative (default: no action verb)");
    }

    if (opts.propose_beyond_ask) {
        mission.beyond_ask = propose_beyond_ask(narrative);
    }

    mission.mission_sha256 = mission_digest(mission);
    return mission;
}

CompiledMission compile_narrative(const std::string& narrative,
                                  const NarrativeOptions& opts) {
    /* The direct operator narrative is origin 0: U08 scans and flags it, and
     * the instruction guard still owns quarantine.  Callers that ingest
     * external text (agent history, web fetch, MCP tool output, external
     * workspace repo) must pass their real origin through
     * compile_narrative_with_origin so U08 can quarantine it. */
    return compile_narrative_with_origin(narrative, opts,
                                         cyber::fortress::TrustOrigin::SignedOperatorCommand);
}

std::string render_compiled_mission(const CompiledMission& mission) {
    std::ostringstream os;
    os << "COMPILED MISSION sha256:" << mission.mission_sha256 << "\n"
       << "  objective        " << mission.slots.objective << "\n"
       << "  subject          " << mission.slots.subject << "\n"
       << "  scope            " << mission.slots.scope << "\n"
       << "  deliverable      " << mission.slots.deliverable << "\n"
       << "  constraints      " << mission.slots.constraints << "\n"
       << "  success          " << mission.slots.success_criteria << "\n"
       << "  non_goals        " << mission.slots.non_goals << "\n"
       << "  risk_tolerance   " << mission.slots.risk_tolerance << "\n";
    for (const auto& u : mission.slots.unknowns) os << "  unknown          " << u << "\n";
    for (const auto& q : mission.clarifying_questions) os << "  question         " << q << "\n";
    for (const auto& a : mission.assumptions) os << "  assumption       " << a << "\n";
    for (const auto& b : mission.beyond_ask) os << "  " << b << "\n";
    for (const auto& i : mission.intents) {
        const auto off = i.slots.find("span_offset");
        const auto len = i.slots.find("span_length");
        os << "  intent           " << i.kind << " ["
           << (off == i.slots.end() ? std::string("?") : off->second) << "+"
           << (len == i.slots.end() ? std::string("?") : len->second) << "] "
           << i.narrative << "\n";
    }
    return os.str();
}

/* ============================================================================
 * Turn serialization
 * ============================================================================ */

std::string serialize_turn(const Turn& turn) {
    std::ostringstream os;
    os << "id=" << turn.id << '\x1f'
       << "conv=" << turn.conversation_id << '\x1f'
       << "parent=" << turn.parent_id << '\x1f'
       << "role=" << role_name(turn.role) << '\x1f'
       << "intent=" << turn.intent << '\x1f'
       << "render=" << render_class_name(turn.render_class) << '\x1f'
       << "created=" << turn.created_ns << '\x1f'
       << "edited_from=" << turn.edited_from << '\x1f'
       << "status=" << turn.status << '\x1f'
       << "text=" << turn.text.size() << ':' << turn.text << '\x1f'
       << "anchors=" << turn.anchors.size();
    for (const auto& a : turn.anchors) {
        os << '\x1f' << anchor_kind_name(a.kind) << ':' << a.value.size() << ':' << a.value;
    }
    return os.str();
}

std::string serialize_history(const std::vector<Turn>& turns) {
    std::string out;
    for (const auto& t : turns) {
        out += serialize_turn(t);
        out.push_back('\x1e');
    }
    return out;
}

/* ============================================================================
 * ConversationStore
 * ============================================================================ */

const char* ConversationStore::schema_sql() noexcept {
    return R"SQL(
CREATE TABLE IF NOT EXISTS conversation (
    id          TEXT PRIMARY KEY,
    created_ns  INTEGER NOT NULL,
    title       TEXT
);

CREATE TABLE IF NOT EXISTS turn (
    id              TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversation(id),
    parent_id       TEXT REFERENCES turn(id),
    role            TEXT NOT NULL CHECK (role IN ('OPERATOR','CONTROLLER','TOOL')),
    text            TEXT NOT NULL,
    intent          TEXT NOT NULL,
    anchors_json    TEXT NOT NULL,
    render_class    TEXT NOT NULL CHECK (render_class IN
                        ('FACT','INFERENCE','HYPOTHESIS','NODATA')),
    created_ns      INTEGER NOT NULL,
    edited_from     TEXT,
    status          TEXT NOT NULL CHECK (status IN
                        ('STREAMING','COMPLETE','INTERRUPTED','CANCELLED','ERROR'))
);

CREATE INDEX IF NOT EXISTS idx_turn_conversation_created
    ON turn(conversation_id, created_ns);

CREATE TABLE IF NOT EXISTS conductor_intent (
    id              TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversation(id),
    kind            TEXT NOT NULL,
    intent_json     TEXT NOT NULL,
    created_ns      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_conductor_intent_conversation
    ON conductor_intent(conversation_id, created_ns);

CREATE TABLE IF NOT EXISTS turn_annotation (
    turn_id     TEXT NOT NULL REFERENCES turn(id),
    ordinal     INTEGER NOT NULL,
    key         TEXT NOT NULL,
    value       TEXT NOT NULL,
    line_start  INTEGER NOT NULL,
    line_end    INTEGER NOT NULL,
    PRIMARY KEY (turn_id, ordinal)
);

CREATE TABLE IF NOT EXISTS critique_receipt (
    id              TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversation(id),
    turn_id         TEXT NOT NULL,
    marker          TEXT NOT NULL,
    original_sha256 TEXT NOT NULL,
    prompt_sha256   TEXT NOT NULL,
    created_ns      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_critique_receipt_conversation
    ON critique_receipt(conversation_id, created_ns);

CREATE TABLE IF NOT EXISTS prefix_epoch_event (
    id              TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversation(id),
    turn_id         TEXT,
    kind            TEXT NOT NULL,
    epoch           INTEGER NOT NULL,
    old_sha256      TEXT NOT NULL,
    new_sha256      TEXT NOT NULL,
    reason          TEXT NOT NULL,
    rendered        TEXT NOT NULL,
    created_ns      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_prefix_epoch_event_conversation
    ON prefix_epoch_event(conversation_id, created_ns);
)SQL";
}

/* ============================================================================
 * Plan 39 GitHarness DAG mirror hook (ConversationStore -> Frontier WAL)
 *
 * State lives in a process-local registry keyed by the store address instead
 * of new ConversationStore members: the public class layout stays unchanged
 * for already-built shared-library consumers, and the feature is inert until
 * explicitly enabled (or CYBER_CONVERSATION_DAG_WAL is set).
 * ========================================================================== */

namespace {

struct DagMirrorState {
    bool        enabled = false;
    std::string wal_path;
    std::string last_status = "not-configured";
    std::string last_node_sha256;
};

struct DagMirrorRegistry {
    std::mutex mutex;
    std::unordered_map<const ConversationStore*, DagMirrorState> states;
};

DagMirrorRegistry& dag_mirror_registry() {
    static DagMirrorRegistry* registry = new DagMirrorRegistry();
    return *registry;
}

std::string dag_mirror_payload(const Turn& turn) {
    std::ostringstream os;
    os << "{\"conversation_id\":\"" << json_escape(turn.conversation_id)
       << "\",\"turn_id\":\"" << json_escape(turn.id)
       << "\",\"parent_turn_id\":\"" << json_escape(turn.parent_id)
       << "\",\"role\":\"" << json_escape(role_name(turn.role))
       << "\",\"intent\":\"" << json_escape(turn.intent)
       << "\",\"render_class\":\"" << json_escape(render_class_name(turn.render_class))
       << "\",\"status\":\"" << json_escape(turn.status)
       << "\",\"edited_from\":\"" << json_escape(turn.edited_from)
       << "\",\"anchors\":" << turn.anchors.size()
       << ",\"content\":\"" << json_escape(turn.text) << "\"}";
    return os.str();
}

std::string dag_payload_string(const std::string& payload, std::string_view key,
                               bool& ok) {
    ok = false;
    if (payload.empty() || payload.front() != '{') return {};
    const cyber::json::ParseResult parsed = cyber::json::parse(payload, 16);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) return {};
    std::string value;
    if (!cyber::json::read_string(parsed.value, key, &value)) return {};
    ok = true;
    return value;
}

std::optional<cyber::dag::GitHarnessNode> dag_find_turn_node(
    const cyber::dag::GitHarnessDag& dag, std::string_view conversation_id,
    std::string_view turn_id) {
    for (const auto& node : dag.nodes()) {
        bool has_conv = false;
        bool has_turn = false;
        const std::string conv =
            dag_payload_string(node.payload_json, "conversation_id", has_conv);
        const std::string tid =
            dag_payload_string(node.payload_json, "turn_id", has_turn);
        if (has_conv && has_turn && conv == conversation_id && tid == turn_id) {
            return node;
        }
    }
    return std::nullopt;
}

std::optional<cyber::dag::GitHarnessNode> dag_find_root(
    const cyber::dag::GitHarnessDag& dag) {
    for (const auto& node : dag.nodes()) {
        if (node.kind == cyber::dag::GitHarnessNodeKind::Root) return node;
    }
    return std::nullopt;
}

cyber::dag::GitHarnessProvenance dag_provenance_for_role(Role role) noexcept {
    switch (role) {
        case Role::Operator:   return cyber::dag::GitHarnessProvenance::Operator;
        case Role::Controller: return cyber::dag::GitHarnessProvenance::System;
        case Role::Tool:       return cyber::dag::GitHarnessProvenance::Tool;
    }
    return cyber::dag::GitHarnessProvenance::System;
}

std::string dag_fork_hypothesis_id(const Turn& turn) {
    static constexpr std::string_view kPrefix = "BRANCH_FORK:";
    if (turn.text.rfind(kPrefix, 0) != 0) return turn.id;
    const std::string_view rest =
        std::string_view(turn.text).substr(kPrefix.size());
    const size_t colon = rest.find(':');
    const std::string_view hypothesis =
        (colon == std::string_view::npos) ? rest : rest.substr(colon + 1);
    return hypothesis.empty() ? turn.id : std::string(hypothesis);
}

bool dag_mirror_one(ConversationStore& store, const Turn& turn, std::string* status,
                    std::string* node_sha_out) {
    using namespace cyber::dag;
    using namespace cyber::storage;

    std::string wal_path;
    {
        auto& registry = dag_mirror_registry();
        std::lock_guard<std::mutex> lock(registry.mutex);
        const auto it = registry.states.find(&store);
        if (it == registry.states.end() || !it->second.enabled) {
            if (status) *status = "not-configured";
            return false;
        }
        wal_path = it->second.wal_path;
    }

    auto fail = [&](std::string why) {
        if (status) *status = why.empty() ? std::string("NODATA:dag-mirror-failed")
                                          : std::move(why);
        return false;
    };

    FrontierWalStore wal;
    std::string werr;
    if (!wal.open(wal_path, false, &werr)) {
        return fail(werr.empty() ? std::string("NODATA:wal-open-failed") : werr);
    }
    GitHarnessDag dag;
    std::string lerr;
    if (!dag.load(wal, &lerr)) {
        return fail(lerr.empty() ? std::string("RED:dag-load-failed") : lerr);
    }

    std::string root_sha;
    if (const auto existing_root = dag_find_root(dag)) {
        root_sha = existing_root->node_sha256;
    } else {
        if (!dag.nodes().empty()) return fail("RED:dag-root-missing");
        const auto root = dag.create_root(
            GitHarnessMode::Talker, "chat", GitHarnessProvenance::System,
            "{\"kind\":\"conversation-mirror-root.v1\"}",
            static_cast<int64_t>(cyber::core::now_ns()));
        if (!root.ok) return fail(root.status);
        root_sha = root.node_sha256;
    }

    /* Backfill any unmirrored ancestors of the same conversation so enabling
     * the hook mid-conversation still produces one connected WAL chain. */
    std::vector<Turn> chain;
    chain.push_back(turn);
    std::string cursor = turn.parent_id;
    while (!cursor.empty()) {
        if (dag_find_turn_node(dag, turn.conversation_id, cursor).has_value()) break;
        const auto parent = store.get_turn(cursor);
        if (!parent || parent->conversation_id != turn.conversation_id) {
            return fail("NODATA:mirror-parent-turn-absent:" + cursor);
        }
        chain.push_back(*parent);
        cursor = parent->parent_id;
        if (chain.size() > 4096u) return fail("NODATA:mirror-chain-too-deep");
    }
    std::reverse(chain.begin(), chain.end());

    std::string last_sha;
    for (const Turn& t : chain) {
        if (const auto existing = dag_find_turn_node(dag, t.conversation_id, t.id)) {
            last_sha = existing->node_sha256;
            continue;
        }
        std::optional<GitHarnessNode> parent_node;
        std::string parent_sha;
        if (t.parent_id.empty()) {
            parent_sha = root_sha;
        } else {
            parent_node = dag_find_turn_node(dag, t.conversation_id, t.parent_id);
            if (!parent_node) {
                return fail("NODATA:mirror-parent-turn-absent:" + t.parent_id);
            }
            parent_sha = parent_node->node_sha256;
        }

        GitHarnessAppendSpec spec;
        spec.parents = {parent_sha};
        spec.provenance_channel = dag_provenance_for_role(t.role);
        spec.payload_json = dag_mirror_payload(t);
        spec.ts_ns = static_cast<int64_t>(t.created_ns);
        if (t.intent == "branch_fork") {
            spec.kind = GitHarnessNodeKind::Fork;
            spec.mode = GitHarnessMode::Reasoner;
            spec.phase = "PH2";
            spec.hypothesis_id = dag_fork_hypothesis_id(t);
        } else if (t.intent == "branch_rollback") {
            spec.kind = GitHarnessNodeKind::Abort;
            spec.mode = GitHarnessMode::Reasoner;
            spec.phase = parent_node ? parent_node->phase : std::string("PH2");
            spec.hypothesis_id =
                parent_node ? parent_node->hypothesis_id : std::string();
        } else {
            const bool branch =
                parent_node && (parent_node->mode == GitHarnessMode::Reasoner ||
                                parent_node->kind == GitHarnessNodeKind::Fork);
            spec.kind = GitHarnessNodeKind::Turn;
            spec.mode = branch ? GitHarnessMode::Reasoner : GitHarnessMode::Talker;
            spec.phase = branch && parent_node ? parent_node->phase : std::string("chat");
            if (branch && parent_node) spec.hypothesis_id = parent_node->hypothesis_id;
        }

        const GitHarnessAppendResult appended = dag.append(spec);
        if (!appended.ok) return fail(appended.status);
        last_sha = appended.node_sha256;
    }

    std::string verr;
    if (!dag.verify_chain(&verr)) return fail(verr);
    if (!dag.persist(wal, &werr)) {
        return fail(werr.empty() ? std::string("NODATA:wal-persist-failed") : werr);
    }
    if (!wal.verify_git_harness_parents(&werr)) {
        return fail(werr.empty() ? std::string("RED:wal-parents-invalid") : werr);
    }
    if (node_sha_out) *node_sha_out = last_sha;
    if (status) *status = "OK:mirrored";
    return true;
}

void mirror_conversation_turn(ConversationStore& store, const Turn& turn) {
    std::string status;
    std::string node_sha;
    try {
        (void)dag_mirror_one(store, turn, &status, &node_sha);
    } catch (const std::exception& e) {
        status = std::string("NODATA:mirror-exception:") + e.what();
        node_sha.clear();
    } catch (...) {
        status = "NODATA:mirror-exception";
        node_sha.clear();
    }
    if (status == "not-configured") return;
    auto& registry = dag_mirror_registry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    const auto it = registry.states.find(&store);
    if (it == registry.states.end() || !it->second.enabled) return;
    it->second.last_status = std::move(status);
    it->second.last_node_sha256 = std::move(node_sha);
}

} // namespace

ConversationStore::ConversationStore(const std::string& db_path) : path_(db_path) {
    const std::filesystem::path p(db_path);
    if (p.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
    }

    const SqliteApi& api = SqliteApi::get();
    const int rc = api.open_v2(db_path.c_str(), &db_,
                               SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                               nullptr);
    if (rc != SQLITE_OK || !db_) {
        const std::string msg = db_ ? api.errmsg(db_) : std::string("sqlite3_open_v2 failed");
        if (db_) {
            api.close_v2(db_);
            db_ = nullptr;
        }
        throw std::runtime_error("ConversationStore open failed: " + msg);
    }
    api.busy_timeout(db_, 5000);
    exec_sql(db_,
             "PRAGMA journal_mode=WAL;"
             "PRAGMA synchronous=NORMAL;"
             "PRAGMA foreign_keys=ON;"
             "PRAGMA busy_timeout=5000;");
    exec_sql(db_, schema_sql());
    /* Default-inert DAG mirror: opt in explicitly, or via the environment so
     * the shipped chat paths can share one frontier WAL without code changes.
     * An unavailable WAL never blocks opening the conversation ledger; the
     * typed failure stays visible through dag_mirror_last_status(). */
    const char* mirror_env = std::getenv("CYBER_CONVERSATION_DAG_WAL");
    if (mirror_env != nullptr && mirror_env[0] != '\0') {
        std::string ignored;
        (void)enable_dag_mirror(mirror_env, &ignored);
    }
}

ConversationStore::~ConversationStore() {
    {
        auto& registry = dag_mirror_registry();
        std::lock_guard<std::mutex> lock(registry.mutex);
        registry.states.erase(this);
    }
    if (db_) {
        SqliteApi::get().close_v2(db_);
        db_ = nullptr;
    }
}

bool ConversationStore::enable_dag_mirror(const std::string& frontier_wal_path,
                                          std::string* err) {
    auto set_failure = [&](std::string why) {
        if (err) *err = why;
        auto& registry = dag_mirror_registry();
        std::lock_guard<std::mutex> lock(registry.mutex);
        auto& state = registry.states[this];
        state.enabled = false;
        state.wal_path.clear();
        state.last_status = why;
        state.last_node_sha256.clear();
        return false;
    };
    if (frontier_wal_path.empty()) {
        return set_failure("NODATA:frontier-db-not-provided");
    }
    cyber::storage::FrontierWalStore wal;
    std::string werr;
    if (!wal.open(frontier_wal_path, false, &werr)) {
        return set_failure(werr.empty() ? std::string("NODATA:wal-open-failed") : werr);
    }
    cyber::dag::GitHarnessDag dag;
    std::string lerr;
    if (!dag.load(wal, &lerr)) {
        return set_failure(lerr.empty() ? std::string("RED:dag-load-failed") : lerr);
    }
    auto& registry = dag_mirror_registry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    auto& state = registry.states[this];
    state.enabled = true;
    state.wal_path = frontier_wal_path;
    state.last_status = "OK:enabled";
    state.last_node_sha256.clear();
    if (err) err->clear();
    return true;
}

void ConversationStore::disable_dag_mirror() noexcept {
    auto& registry = dag_mirror_registry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    auto& state = registry.states[this];
    state.enabled = false;
    state.wal_path.clear();
    state.last_status = "not-configured";
    state.last_node_sha256.clear();
}

bool ConversationStore::dag_mirror_enabled() const noexcept {
    auto& registry = dag_mirror_registry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    const auto it = registry.states.find(this);
    return it != registry.states.end() && it->second.enabled;
}

std::string ConversationStore::dag_mirror_wal_path() const {
    auto& registry = dag_mirror_registry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    const auto it = registry.states.find(this);
    return it == registry.states.end() ? std::string() : it->second.wal_path;
}

std::string ConversationStore::dag_mirror_last_status() const {
    auto& registry = dag_mirror_registry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    const auto it = registry.states.find(this);
    return it == registry.states.end() ? std::string("not-configured")
                                       : it->second.last_status;
}

std::string ConversationStore::dag_mirror_last_node_sha256() const {
    auto& registry = dag_mirror_registry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    const auto it = registry.states.find(this);
    return it == registry.states.end() ? std::string() : it->second.last_node_sha256;
}

std::string ConversationStore::dag_node_for_turn(std::string_view turn_id) const {
    if (turn_id.empty()) return {};
    const std::string wal_path = dag_mirror_wal_path();
    if (wal_path.empty()) return {};
    cyber::storage::FrontierWalStore wal;
    std::string werr;
    if (!wal.open(wal_path, true, &werr)) return {};
    cyber::dag::GitHarnessDag dag;
    std::string lerr;
    if (!dag.load(wal, &lerr)) return {};
    for (const auto& node : dag.nodes()) {
        bool ok = false;
        const std::string tid = dag_payload_string(node.payload_json, "turn_id", ok);
        if (ok && tid == turn_id) return node.node_sha256;
    }
    return {};
}

std::string ConversationStore::create_conversation(std::string_view title) {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    const std::string id = make_id("cnv");
    Stmt stmt(prepare(db_, "INSERT INTO conversation(id, created_ns, title) VALUES(?,?,?)"));
    bind_text(stmt.get(), 1, id);
    SqliteApi::get().bind_int64(stmt.get(), 2, static_cast<int64_t>(cyber::core::now_ns()));
    bind_text(stmt.get(), 3, title);
    if (SqliteApi::get().step(stmt.get()) != SQLITE_DONE) {
        throw std::runtime_error("create_conversation insert failed");
    }
    return id;
}

bool ConversationStore::has_conversation(std::string_view conversation_id) const {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    Stmt stmt(prepare(db_, "SELECT 1 FROM conversation WHERE id=? LIMIT 1"));
    bind_text(stmt.get(), 1, conversation_id);
    return SqliteApi::get().step(stmt.get()) == SQLITE_ROW;
}

std::optional<std::string> ConversationStore::most_recent_conversation() const {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    /* Newest turn wins; a conversation with no turns falls back to its creation
     * time. Ties are broken deterministically by conversation creation order. */
    Stmt stmt(prepare(db_,
        "SELECT c.id FROM conversation c "
        "LEFT JOIN (SELECT conversation_id, MAX(created_ns) AS last_ns "
        "           FROM turn GROUP BY conversation_id) t "
        "  ON t.conversation_id = c.id "
        "ORDER BY COALESCE(t.last_ns, c.created_ns) DESC, c.created_ns DESC, c.id DESC "
        "LIMIT 1"));
    if (SqliteApi::get().step(stmt.get()) != SQLITE_ROW) return std::nullopt;
    return column_text(stmt.get(), 0);
}

Turn ConversationStore::insert_turn(std::string_view conversation_id,
                                    std::string_view parent_id,
                                    Role role,
                                    std::string_view text,
                                    std::string_view intent,
                                    const std::vector<Anchor>& anchors,
                                    RenderClass render_class,
                                    std::string_view edited_from,
                                    std::string_view turn_id,
                                    TurnStatus status) {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    const SqliteApi& api = SqliteApi::get();

    if (!parent_id.empty()) {
        Stmt parent(prepare(db_, "SELECT conversation_id FROM turn WHERE id=?"));
        bind_text(parent.get(), 1, parent_id);
        if (api.step(parent.get()) != SQLITE_ROW) {
            throw std::runtime_error("append_turn: parent not found: " + std::string(parent_id));
        }
        if (column_text(parent.get(), 0) != conversation_id) {
            throw std::runtime_error("append_turn: parent belongs to another conversation");
        }
    }

    uint64_t created = cyber::core::now_ns();
    {
        Stmt max_stmt(prepare(db_,
            "SELECT COALESCE(MAX(created_ns),0) FROM turn WHERE conversation_id=?"));
        bind_text(max_stmt.get(), 1, conversation_id);
        if (api.step(max_stmt.get()) == SQLITE_ROW) {
            const uint64_t max_ns = static_cast<uint64_t>(api.column_int64(max_stmt.get(), 0));
            if (created <= max_ns) created = max_ns + 1;
        }
    }

    Turn turn;
    turn.id              = turn_id.empty() ? make_id("trn") : std::string(turn_id);
    turn.conversation_id = std::string(conversation_id);
    turn.parent_id       = std::string(parent_id);
    turn.role            = role;
    turn.text            = std::string(text);
    turn.intent          = std::string(intent);
    turn.anchors         = anchors;
    turn.render_class    = render_class;
    turn.created_ns      = created;
    turn.edited_from     = std::string(edited_from);
    turn.status          = turn_status_name(status);

    const std::string anchors_json = serialize_anchors(anchors);
    Stmt stmt(prepare(db_,
        "INSERT INTO turn(id, conversation_id, parent_id, role, text, intent, "
        "anchors_json, render_class, created_ns, edited_from, status) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)"));
    bind_text(stmt.get(), 1, turn.id);
    bind_text(stmt.get(), 2, turn.conversation_id);
    bind_text_or_null(stmt.get(), 3, turn.parent_id);
    bind_text(stmt.get(), 4, role_name(role));
    bind_text(stmt.get(), 5, turn.text);
    bind_text(stmt.get(), 6, turn.intent);
    bind_text(stmt.get(), 7, anchors_json);
    bind_text(stmt.get(), 8, render_class_name(render_class));
    api.bind_int64(stmt.get(), 9, static_cast<int64_t>(turn.created_ns));
    bind_text_or_null(stmt.get(), 10, turn.edited_from);
    bind_text(stmt.get(), 11, turn.status);

    if (api.step(stmt.get()) != SQLITE_DONE) {
        throw std::runtime_error("append_turn insert failed: " + std::string(api.errmsg(db_)));
    }
    /* Plan 39 additive projection: after the SQLite turn is durable, mirror it
     * into the configured frontier WAL GitHarnessDag. Disabled by default; a
     * mirror failure is recorded as typed status and never rewrites the row. */
    mirror_conversation_turn(*this, turn);
    return turn;
}

Turn ConversationStore::append_turn(std::string_view conversation_id,
                                    std::string_view parent_id,
                                    Role role,
                                    std::string_view text,
                                    std::string_view intent,
                                    const std::vector<Anchor>& anchors,
                                    RenderClass render_class) {
    return insert_turn(conversation_id, parent_id, role, text, intent, anchors,
                       render_class, {});
}

Turn ConversationStore::append_turn_once(std::string_view turn_id,
                                        std::string_view conversation_id,
                                        std::string_view parent_id,
                                        Role role,
                                        std::string_view text,
                                        std::string_view intent,
                                        const std::vector<Anchor>& anchors,
                                        RenderClass render_class,
                                        TurnStatus status) {
    if (turn_id.empty()) {
        throw std::invalid_argument("append_turn_once: empty turn id");
    }
    /* Identity is the id: a second writer of the same logical turn returns the
     * first row instead of appending a duplicate. */
    {
        std::lock_guard<std::recursive_mutex> lock(db_mutex_);
        if (const auto existing = get_turn(turn_id)) {
            if (existing->conversation_id != conversation_id) {
                throw std::runtime_error(
                    "append_turn_once: turn id belongs to another conversation: " +
                    std::string(turn_id));
            }
            return *existing;
        }
    }
    try {
        return insert_turn(conversation_id, parent_id, role, text, intent, anchors,
                           render_class, {}, turn_id, status);
    } catch (const std::exception&) {
        /* Another process may have won the same id between the check and the
         * insert: converge on its row instead of surfacing a PK conflict. */
        if (const auto existing = get_turn(turn_id)) return *existing;
        throw;
    }
}

HistoryLoad ConversationStore::load_history(std::string_view conversation_id) const {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    HistoryLoad out;
    const std::string sql = std::string("SELECT ") + kTurnColumns +
        " FROM turn WHERE conversation_id=? ORDER BY created_ns, rowid";
    Stmt stmt(prepare(db_, sql.c_str()));
    bind_text(stmt.get(), 1, conversation_id);
    while (SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
        Turn turn;
        std::string why;
        if (read_turn(stmt.get(), &turn, &why)) {
            out.turns.push_back(std::move(turn));
        } else {
            /* Skip the corrupt row, keep the valid ones, and never hide it. */
            out.errors.push_back(std::move(why));
        }
    }
    return out;
}

std::vector<Turn> ConversationStore::history(std::string_view conversation_id) const {
    HistoryLoad load = load_history(conversation_id);
    if (!load.errors.empty()) throw std::runtime_error(load.errors.front());
    return std::move(load.turns);
}

std::vector<Turn> ConversationStore::branch(std::string_view conversation_id,
                                            std::string_view from_turn) const {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    std::vector<Turn> out;
    if (from_turn.empty()) return out;

    std::string cursor(from_turn);
    while (!cursor.empty()) {
        auto turn = get_turn(cursor);
        if (!turn) break;
        if (turn->conversation_id != conversation_id) break;
        cursor = turn->parent_id;
        out.push_back(std::move(*turn));
    }
    std::reverse(out.begin(), out.end());
    return out;
}

Turn ConversationStore::edit_turn(std::string_view conversation_id,
                                  std::string_view turn_id,
                                  std::string_view new_text) {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    const auto original = get_turn(turn_id);
    if (!original) throw std::runtime_error("edit_turn: turn not found");
    if (original->conversation_id != conversation_id) {
        throw std::runtime_error("edit_turn: turn belongs to another conversation");
    }
    return insert_turn(conversation_id, original->id, original->role, new_text,
                       original->intent, {}, original->render_class, original->id);
}

std::optional<Turn> ConversationStore::get_turn(std::string_view turn_id) const {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    const std::string sql = std::string("SELECT ") + kTurnColumns + " FROM turn WHERE id=?";
    Stmt stmt(prepare(db_, sql.c_str()));
    bind_text(stmt.get(), 1, turn_id);
    if (SqliteApi::get().step(stmt.get()) != SQLITE_ROW) return std::nullopt;
    Turn turn;
    std::string why;
    if (!read_turn(stmt.get(), &turn, &why)) throw std::runtime_error(why);
    return turn;
}

std::string ConversationStore::append_conductor_intent(
    std::string_view conversation_id, const ConductorIntent& intent) {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    if (!has_conversation(conversation_id)) {
        throw std::runtime_error("append_conductor_intent: unknown conversation");
    }
    const SqliteApi& api = SqliteApi::get();
    const std::string id = make_id("cin");

    uint64_t created = cyber::core::now_ns();
    {
        Stmt max_stmt(prepare(db_,
            "SELECT COALESCE(MAX(created_ns),0) FROM conductor_intent WHERE conversation_id=?"));
        bind_text(max_stmt.get(), 1, conversation_id);
        if (api.step(max_stmt.get()) == SQLITE_ROW) {
            const uint64_t max_ns = static_cast<uint64_t>(api.column_int64(max_stmt.get(), 0));
            if (created <= max_ns) created = max_ns + 1;
        }
    }

    Stmt stmt(prepare(db_,
        "INSERT INTO conductor_intent(id, conversation_id, kind, intent_json, created_ns) "
        "VALUES(?,?,?,?,?)"));
    bind_text(stmt.get(), 1, id);
    bind_text(stmt.get(), 2, conversation_id);
    bind_text(stmt.get(), 3, intent.kind);
    bind_text(stmt.get(), 4, serialize_conductor_intent(intent));
    api.bind_int64(stmt.get(), 5, static_cast<int64_t>(created));
    if (api.step(stmt.get()) != SQLITE_DONE) {
        throw std::runtime_error("append_conductor_intent insert failed: " +
                                 std::string(api.errmsg(db_)));
    }
    return id;
}

std::vector<ConductorIntent> ConversationStore::conductor_intents(
    std::string_view conversation_id) const {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    std::vector<ConductorIntent> out;
    Stmt stmt(prepare(db_,
        "SELECT intent_json FROM conductor_intent WHERE conversation_id=? "
        "ORDER BY created_ns, rowid"));
    bind_text(stmt.get(), 1, conversation_id);
    while (SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
        if (auto parsed = parse_conductor_intent(column_text(stmt.get(), 0))) {
            out.push_back(std::move(*parsed));
        }
    }
    return out;
}

/* ============================================================================
 * Per-conversation turn serialization
 *
 * The SQLite connection is opened NOMUTEX, so db_mutex_ serializes every
 * statement. A whole turn (history read -> model call -> append) additionally
 * holds one mutex per conversation id: same-id turns queue in order, different
 * ids use different mutexes and run independently. The map holds weak_ptrs so
 * an idle conversation releases its mutex.
 * ============================================================================ */

std::shared_ptr<std::recursive_mutex> ConversationStore::turn_mutex_for(
    std::string_view conversation_id) {
    std::lock_guard<std::mutex> lock(turn_locks_mutex_);
    const std::string key(conversation_id);
    auto it = turn_locks_.find(key);
    if (it != turn_locks_.end()) {
        if (auto existing = it->second.lock()) return existing;
    }
    auto fresh = std::make_shared<std::recursive_mutex>();
    turn_locks_[key] = fresh;
    return fresh;
}

ConversationStore::TurnLock::TurnLock(ConversationStore& store,
                                      std::string_view conversation_id)
    : mutex_(store.turn_mutex_for(conversation_id)), lock_(*mutex_) {}

ConversationStore::TurnLock::~TurnLock() = default;

/* ============================================================================
 * Structured response annotations: typed span validation + exact persistence
 * ============================================================================ */

std::string validate_response_annotations(const std::vector<ResponseAnnotation>& annotations,
                                          uint32_t receipt_lines) {
    for (const auto& annotation : annotations) {
        if (annotation.line_start == 0 && annotation.line_end == 0) continue; /* no span */
        const std::string label = annotation.key.empty() ? std::string("<span>") : annotation.key;
        if (annotation.line_start == 0 || annotation.line_end < annotation.line_start) {
            return "NODATA:annotation-span-inverted:" + label;
        }
        if (receipt_lines != 0 && annotation.line_end > receipt_lines) {
            return "NODATA:annotation-span-out-of-range:" + label;
        }
    }
    return {};
}

void ConversationStore::save_turn_annotations(
    std::string_view turn_id, const std::vector<ResponseAnnotation>& annotations,
    uint32_t receipt_lines) {
    const std::string invalid = validate_response_annotations(annotations, receipt_lines);
    if (!invalid.empty()) throw std::runtime_error(invalid);

    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    {
        Stmt check(prepare(db_, "SELECT 1 FROM turn WHERE id=?"));
        bind_text(check.get(), 1, turn_id);
        if (SqliteApi::get().step(check.get()) != SQLITE_ROW) {
            throw std::runtime_error("save_turn_annotations: unknown turn: " +
                                     std::string(turn_id));
        }
    }

    exec_sql(db_, "BEGIN IMMEDIATE");
    try {
        {
            Stmt del(prepare(db_, "DELETE FROM turn_annotation WHERE turn_id=?"));
            bind_text(del.get(), 1, turn_id);
            if (SqliteApi::get().step(del.get()) != SQLITE_DONE) {
                throw std::runtime_error("save_turn_annotations: delete failed");
            }
        }
        if (!annotations.empty()) {
            Stmt ins(prepare(db_,
                "INSERT INTO turn_annotation(turn_id, ordinal, key, value, "
                "line_start, line_end) VALUES(?,?,?,?,?,?)"));
            for (size_t i = 0; i < annotations.size(); ++i) {
                const ResponseAnnotation& a = annotations[i];
                if (i != 0) SqliteApi::get().reset(ins.get());
                bind_text(ins.get(), 1, turn_id);
                SqliteApi::get().bind_int64(ins.get(), 2, static_cast<int64_t>(i));
                bind_text(ins.get(), 3, a.key);
                bind_text(ins.get(), 4, a.value);
                SqliteApi::get().bind_int64(ins.get(), 5, static_cast<int64_t>(a.line_start));
                SqliteApi::get().bind_int64(ins.get(), 6, static_cast<int64_t>(a.line_end));
                if (SqliteApi::get().step(ins.get()) != SQLITE_DONE) {
                    throw std::runtime_error("save_turn_annotations: insert failed");
                }
            }
        }
        exec_sql(db_, "COMMIT");
    } catch (...) {
        try {
            exec_sql(db_, "ROLLBACK");
        } catch (...) {
        }
        throw;
    }
}

std::vector<ResponseAnnotation> ConversationStore::load_turn_annotations(
    std::string_view turn_id) const {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    std::vector<ResponseAnnotation> out;
    Stmt stmt(prepare(db_,
        "SELECT key, value, line_start, line_end FROM turn_annotation "
        "WHERE turn_id=? ORDER BY ordinal"));
    bind_text(stmt.get(), 1, turn_id);
    while (SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
        ResponseAnnotation a;
        a.key        = column_text(stmt.get(), 0);
        a.value      = column_text(stmt.get(), 1);
        a.line_start = static_cast<uint32_t>(SqliteApi::get().column_int64(stmt.get(), 2));
        a.line_end   = static_cast<uint32_t>(SqliteApi::get().column_int64(stmt.get(), 3));
        out.push_back(std::move(a));
    }
    return out;
}

CritiqueReceipt ConversationStore::append_critique_receipt(
    std::string_view conversation_id, std::string_view turn_id,
    std::string_view marker, std::string_view original_sha256,
    std::string_view prompt_sha256) {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    /* An empty digest is not a receipt: identity is never guessed. */
    if (original_sha256.empty() || prompt_sha256.empty()) {
        throw std::invalid_argument("NODATA:critique-receipt:empty-sha256");
    }
    {
        Stmt check(prepare(db_, "SELECT 1 FROM conversation WHERE id=?"));
        bind_text(check.get(), 1, conversation_id);
        if (SqliteApi::get().step(check.get()) != SQLITE_ROW) {
            throw std::runtime_error("append_critique_receipt: unknown conversation: " +
                                     std::string(conversation_id));
        }
    }
    CritiqueReceipt row;
    row.id              = make_id("crt");
    row.conversation_id = std::string(conversation_id);
    row.turn_id         = std::string(turn_id);
    row.marker          = std::string(marker);
    row.original_sha256 = std::string(original_sha256);
    row.prompt_sha256   = std::string(prompt_sha256);
    row.created_ns      = cyber::core::now_ns();
    Stmt ins(prepare(db_,
        "INSERT INTO critique_receipt(id, conversation_id, turn_id, marker, "
        "original_sha256, prompt_sha256, created_ns) VALUES(?,?,?,?,?,?,?)"));
    bind_text(ins.get(), 1, row.id);
    bind_text(ins.get(), 2, row.conversation_id);
    bind_text(ins.get(), 3, row.turn_id);
    bind_text(ins.get(), 4, row.marker);
    bind_text(ins.get(), 5, row.original_sha256);
    bind_text(ins.get(), 6, row.prompt_sha256);
    SqliteApi::get().bind_int64(ins.get(), 7, static_cast<int64_t>(row.created_ns));
    if (SqliteApi::get().step(ins.get()) != SQLITE_DONE) {
        throw std::runtime_error("append_critique_receipt: insert failed");
    }
    return row;
}

std::vector<CritiqueReceipt> ConversationStore::critique_receipts(
    std::string_view conversation_id) const {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    std::vector<CritiqueReceipt> out;
    Stmt stmt(prepare(db_,
        "SELECT id, conversation_id, turn_id, marker, original_sha256, "
        "prompt_sha256, created_ns FROM critique_receipt "
        "WHERE conversation_id=? ORDER BY created_ns, id"));
    bind_text(stmt.get(), 1, conversation_id);
    while (SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
        CritiqueReceipt r;
        r.id              = column_text(stmt.get(), 0);
        r.conversation_id = column_text(stmt.get(), 1);
        r.turn_id         = column_text(stmt.get(), 2);
        r.marker          = column_text(stmt.get(), 3);
        r.original_sha256 = column_text(stmt.get(), 4);
        r.prompt_sha256   = column_text(stmt.get(), 5);
        r.created_ns      = static_cast<uint64_t>(SqliteApi::get().column_int64(stmt.get(), 6));
        out.push_back(std::move(r));
    }
    return out;
}

PrefixEpochRecord ConversationStore::append_prefix_epoch_event(
    std::string_view conversation_id, std::string_view turn_id,
    const PrefixEpochEvent& event) {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    if (!event.emitted || event.kind != std::string(kPrefixEpochBumpEvent) ||
        event.old_sha256.empty() || event.new_sha256.empty()) {
        throw std::invalid_argument("NODATA:prefix-epoch-event-not-emitted");
    }
    {
        Stmt check(prepare(db_, "SELECT 1 FROM conversation WHERE id=?"));
        bind_text(check.get(), 1, conversation_id);
        if (SqliteApi::get().step(check.get()) != SQLITE_ROW) {
            throw std::runtime_error("append_prefix_epoch_event: unknown conversation: " +
                                     std::string(conversation_id));
        }
    }
    PrefixEpochRecord row;
    row.id              = make_id("pxe");
    row.conversation_id = std::string(conversation_id);
    row.turn_id         = std::string(turn_id);
    row.kind            = event.kind;
    row.epoch           = event.epoch;
    row.old_sha256      = event.old_sha256;
    row.new_sha256      = event.new_sha256;
    row.reason          = event.reason;
    row.rendered        = event.render();
    row.created_ns      = cyber::core::now_ns();
    Stmt ins(prepare(db_,
        "INSERT INTO prefix_epoch_event(id, conversation_id, turn_id, kind, epoch, "
        "old_sha256, new_sha256, reason, rendered, created_ns) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)"));
    bind_text(ins.get(), 1, row.id);
    bind_text(ins.get(), 2, row.conversation_id);
    bind_text(ins.get(), 3, row.turn_id);
    bind_text(ins.get(), 4, row.kind);
    SqliteApi::get().bind_int64(ins.get(), 5, static_cast<int64_t>(row.epoch));
    bind_text(ins.get(), 6, row.old_sha256);
    bind_text(ins.get(), 7, row.new_sha256);
    bind_text(ins.get(), 8, row.reason);
    bind_text(ins.get(), 9, row.rendered);
    SqliteApi::get().bind_int64(ins.get(), 10, static_cast<int64_t>(row.created_ns));
    if (SqliteApi::get().step(ins.get()) != SQLITE_DONE) {
        throw std::runtime_error("append_prefix_epoch_event: insert failed");
    }
    return row;
}

std::vector<PrefixEpochRecord> ConversationStore::prefix_epoch_events(
    std::string_view conversation_id) const {
    std::lock_guard<std::recursive_mutex> lock(db_mutex_);
    std::vector<PrefixEpochRecord> out;
    Stmt stmt(prepare(db_,
        "SELECT id, conversation_id, turn_id, kind, epoch, old_sha256, "
        "new_sha256, reason, rendered, created_ns FROM prefix_epoch_event "
        "WHERE conversation_id=? ORDER BY created_ns, id"));
    bind_text(stmt.get(), 1, conversation_id);
    while (SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
        PrefixEpochRecord r;
        r.id              = column_text(stmt.get(), 0);
        r.conversation_id = column_text(stmt.get(), 1);
        r.turn_id         = column_text(stmt.get(), 2);
        r.kind            = column_text(stmt.get(), 3);
        r.epoch           = static_cast<uint64_t>(
                                SqliteApi::get().column_int64(stmt.get(), 4));
        r.old_sha256      = column_text(stmt.get(), 5);
        r.new_sha256      = column_text(stmt.get(), 6);
        r.reason          = column_text(stmt.get(), 7);
        r.rendered        = column_text(stmt.get(), 8);
        r.created_ns      = static_cast<uint64_t>(
                                SqliteApi::get().column_int64(stmt.get(), 9));
        out.push_back(std::move(r));
    }
    return out;
}


BoundedHistory compile_bounded_history(const std::vector<Turn>& turns,
                                       const BoundedHistoryOptions& options) {
    BoundedHistory out;
    out.token_budget = options.token_budget;
    if (turns.empty()) {
        out.nodata_reason = "NODATA:no-context-items";
        return out;
    }
    if (options.token_budget == 0) {
        out.nodata_reason = "NODATA:zero-budget";
        return out;
    }

    auto render_line = [&options](const Turn& turn) {
        std::string line = std::string(role_name(turn.role)) + ": " + turn.text;
        if (options.max_turn_chars != 0 && line.size() > options.max_turn_chars) {
            line = line.substr(0, options.max_turn_chars) + "...[truncated]";
        }
        line.push_back('\n');
        return line;
    };

    const size_t count = turns.size();
    const size_t recent = std::min(options.recent_keep, count);
    const size_t recent_first = count - recent;

    std::vector<std::string> ids;
    ids.reserve(count);
    std::vector<cyber::context::ContextItem> items;
    items.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const Turn& turn = turns[i];
        std::string id = turn.id.empty() ? ("turn-" + std::to_string(i)) : turn.id;
        if (std::find(ids.begin(), ids.end(), id) != ids.end()) {
            id += "#" + std::to_string(i);
        }
        ids.push_back(id);

        cyber::context::ContextItem item;
        item.id     = id;
        item.tokens = cyber::context::estimate_tokens(render_line(turn));
        /* Strict recency rank: the newest non-pinned turn always outranks an
         * older one, so a tight budget drops the oldest first. */
        item.ppr = static_cast<double>(i + 1);

        const bool is_recent = i >= recent_first;
        const bool is_system = ieq(turn.intent, "system");
        const bool is_pinned =
            std::find(options.pinned_turn_ids.begin(), options.pinned_turn_ids.end(),
                      turn.id) != options.pinned_turn_ids.end();
        if (is_recent || is_system || is_pinned) {
            item.pinned        = true;
            item.pinned_reason = is_system ? "system" : (is_pinned ? "pinned" : "recent");
        }
        items.push_back(std::move(item));
    }

    cyber::context::Weights weights;
    weights.info_gain   = 0.0;
    weights.ppr         = 1.0;
    weights.uncertainty = 0.0;
    weights.tokens      = 0.0;
    weights.risk        = 0.0;
    weights.redundancy  = 0.0;
    weights.recency     = 0.0;
    weights.anchor      = 0.0;
    weights.diversity   = 0.0;

    cyber::context::SelectionOptions selection_options;
    selection_options.summarize_over_budget = options.summarize_over_budget;
    /* Every item is exempt from the half-budget per-source cap. */
    selection_options.per_source_token_cap = options.token_budget;

    const cyber::context::Selection selection = cyber::context::select_working_set(
        std::move(items), options.token_budget, weights, selection_options);

    out.tokens_used   = selection.tokens_used;
    out.kept          = selection.kept;
    out.dropped       = selection.dropped_count;
    out.over_budget   = selection.over_budget;
    out.nodata_reason = selection.nodata_reason;

    auto index_of = [&ids](const std::string& id) {
        const auto it = std::find(ids.begin(), ids.end(), id);
        return it == ids.end() ? ids.size() : static_cast<size_t>(it - ids.begin());
    };
    std::vector<size_t> kept_idx;
    std::vector<size_t> dropped_idx;
    std::vector<size_t> summarized_idx;
    for (const auto& id : selection.ids) kept_idx.push_back(index_of(id));
    for (const auto& id : selection.dropped) dropped_idx.push_back(index_of(id));
    for (const auto& summary : selection.summarized) summarized_idx.push_back(index_of(summary.id));
    auto sort_uniq = [](std::vector<size_t>& v) {
        std::sort(v.begin(), v.end());
        v.erase(std::unique(v.begin(), v.end()), v.end());
    };
    sort_uniq(kept_idx);
    sort_uniq(dropped_idx);
    sort_uniq(summarized_idx);

    for (const size_t i : kept_idx) {
        out.kept_ids.push_back(ids[i]);
        out.prompt += render_line(turns[i]);
    }
    for (const size_t i : dropped_idx) out.dropped_ids.push_back(ids[i]);
    for (const size_t i : summarized_idx) out.summarized_ids.push_back(ids[i]);
    return out;
}

CompactionAudit audit_compaction(const std::vector<Turn>& turns,
                                 const BoundedHistoryOptions& options,
                                 const std::vector<std::string>& pinned_ids) {
    CompactionAudit audit;
    audit.total_turns = static_cast<uint32_t>(turns.size());
    const BoundedHistory history = compile_bounded_history(turns, options);
    audit.kept          = history.kept;
    audit.dropped       = history.dropped;
    audit.summarized    = static_cast<uint32_t>(history.summarized_ids.size());
    audit.tokens_used   = history.tokens_used;
    audit.token_budget  = options.token_budget;
    audit.over_budget   = history.over_budget;
    audit.within_budget = history.tokens_used <= options.token_budget;
    audit.nodata_reason = history.nodata_reason;
    audit.budget_error =
        !history.nodata_reason.empty() ||
        (history.tokens_used > options.token_budget && !history.over_budget);

    auto contains = [](const std::vector<std::string>& ids,
                       const std::string& id) {
        return std::find(ids.begin(), ids.end(), id) != ids.end();
    };
    auto render_line = [&options](const Turn& turn) {
        std::string line = std::string(role_name(turn.role)) + ": " + turn.text;
        if (options.max_turn_chars != 0 && line.size() > options.max_turn_chars) {
            line = line.substr(0, options.max_turn_chars) + "...[truncated]";
        }
        line.push_back('\n');
        return line;
    };

    for (size_t i = 0; i < turns.size(); ++i) {
        const Turn& turn = turns[i];
        const std::string id =
            turn.id.empty() ? ("turn-" + std::to_string(i)) : turn.id;
        const bool is_pinned =
            contains(pinned_ids, id) || ieq(turn.intent, "system");
        if (is_pinned) {
            ++audit.pinned_expected;
            const bool kept = contains(history.kept_ids, id);
            const bool byte_identical = kept && history.prompt.find(render_line(turn)) !=
                                                   std::string::npos;
            if (byte_identical) {
                ++audit.pinned_recalled;
                ++audit.pinned_byte_identical;
            } else {
                ++audit.pinned_missing;
            }
        }
        if (turn.intent == "task") {
            ++audit.tracked_context_total;
            if (contains(history.kept_ids, id) ||
                contains(history.summarized_ids, id)) {
                ++audit.tracked_context_retained;
            }
        }
    }
    return audit;
}

/* ============================================================================
 * 3b. Persistent chat session: one conversation_id per session key
 *
 * `chat_sessions.db` maps a stable session key (a terminal, a cockpit window,
 * an agent) to the conversation it is continuing, so a second chat turn
 * appends to the same turn DAG instead of opening a fresh empty session.
 * The mapping is the only thing written here; the conversation ledger stays
 * owned by ConversationStore.
 * ============================================================================ */

std::string resume_conversation(ConversationStore& store, const std::string& sessions_db_path,
                                std::string_view session_key, std::string_view title,
                                bool* reused) {
    if (reused) *reused = false;
    if (session_key.empty()) return store.create_conversation(title);

    const std::filesystem::path p(sessions_db_path);
    if (p.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
    }

    const SqliteApi& api = SqliteApi::get();
    sqlite3* db = nullptr;
    if (api.open_v2(sessions_db_path.c_str(), &db,
                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                    nullptr) != SQLITE_OK || !db) {
        if (db) api.close_v2(db);
        /* Never fabricate a saved session: fall back to a new conversation. */
        return store.create_conversation(title);
    }
    struct DbCloser {
        sqlite3* db;
        ~DbCloser() { if (db) SqliteApi::get().close_v2(db); }
    } closer{db};

    api.busy_timeout(db, 5000);
    exec_sql(db,
             "PRAGMA journal_mode=WAL;"
             "PRAGMA busy_timeout=5000;"
             "CREATE TABLE IF NOT EXISTS chat_session("
             "  session_key     TEXT PRIMARY KEY,"
             "  conversation_id TEXT NOT NULL,"
             "  updated_ns      INTEGER NOT NULL);");

    std::string existing;
    {
        Stmt stmt(prepare(db, "SELECT conversation_id FROM chat_session WHERE session_key=?"));
        bind_text(stmt.get(), 1, session_key);
        if (api.step(stmt.get()) == SQLITE_ROW) existing = column_text(stmt.get(), 0);
    }

    if (!existing.empty() && store.has_conversation(existing)) {
        if (reused) *reused = true;
        return existing;
    }

    const std::string conv = store.create_conversation(title);
    Stmt stmt(prepare(db,
        "INSERT INTO chat_session(session_key, conversation_id, updated_ns) VALUES(?,?,?) "
        "ON CONFLICT(session_key) DO UPDATE SET "
        "conversation_id=excluded.conversation_id, updated_ns=excluded.updated_ns"));
    bind_text(stmt.get(), 1, session_key);
    bind_text(stmt.get(), 2, conv);
    api.bind_int64(stmt.get(), 3, static_cast<int64_t>(cyber::core::now_ns()));
    if (api.step(stmt.get()) != SQLITE_DONE) {
        throw std::runtime_error("resume_conversation: chat_session upsert failed");
    }
    return conv;
}

/* The ONE chat-session mapping path shared by the CLI, the cockpit and the
 * daemon. $CYBER_CHAT_SESSIONS_DB overrides it (tests, alternate roots). */
const char* chat_sessions_db_path() noexcept {
    if (const char* env = std::getenv("CYBER_CHAT_SESSIONS_DB"); env && *env) return env;
    return ".cyber/chat_sessions.db";
}

std::string resume_chat_conversation(ConversationStore& store, std::string_view session_key,
                                     std::string_view title, bool* reused) {
    return resume_conversation(store, chat_sessions_db_path(), session_key, title, reused);
}

/* ============================================================================
 * 3c. Read-only SQLite attach (Mode=ReadOnly: no -wal/-shm mutation)
 *
 * Observers attach a live database to an in-memory connection with
 * `mode=ro`. Nothing is written to the file or its -wal/-shm sidecars, and a
 * missing table/schema is a typed NODATA, never a zero that reads as health.
 * ============================================================================ */

std::string uri_encode_path(std::string_view path) {
    std::string out;
    out.reserve(path.size() + 16);
    static constexpr char kHex[] = "0123456789ABCDEF";
    for (const char raw : path) {
        const auto c = static_cast<unsigned char>(raw);
        const bool unreserved = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                                c == '.' || c == '~' || c == '/';
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0Fu]);
        }
    }
    return out;
}

/* Prepares without throwing: a schema that drifted is a typed absence. */
Stmt prepare_optional(sqlite3* db, const char* sql) {
    sqlite3_stmt* stmt = nullptr;
    if (SqliteApi::get().prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        if (stmt) SqliteApi::get().finalize(stmt);
        return Stmt{};
    }
    return Stmt(stmt);
}

class RoAttach final {
public:
    RoAttach() = default;
    ~RoAttach() { if (db_) SqliteApi::get().close_v2(db_); }

    RoAttach(const RoAttach&) = delete;
    RoAttach& operator=(const RoAttach&) = delete;
    RoAttach(RoAttach&&) = delete;
    RoAttach& operator=(RoAttach&&) = delete;

    bool attach(const std::string& path, std::string_view alias, std::string* why) {
        std::error_code ec;
        if (!std::filesystem::exists(path, ec) || ec) {
            if (why) *why = "NODATA:" + std::string(alias) + "-db-absent";
            return false;
        }
        const SqliteApi& api = SqliteApi::get();
        if (!db_ &&
            (api.open_v2(":memory:", &db_,
                         SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                         nullptr) != SQLITE_OK || !db_)) {
            db_ = nullptr;
            if (why) *why = "NODATA:memory-open-failed";
            return false;
        }
        api.busy_timeout(db_, 5000);
        const std::string sql = "ATTACH DATABASE 'file:" + uri_encode_path(path) +
                                "?mode=ro' AS " + std::string(alias);
        char* errmsg = nullptr;
        const int rc = api.exec(db_, sql.c_str(), nullptr, nullptr, &errmsg);
        if (errmsg) api.free(errmsg);
        if (rc != SQLITE_OK) {
            if (why) *why = "NODATA:" + std::string(alias) + "-attach-failed";
            return false;
        }
        if (why) why->clear();
        return true;
    }

    bool has_table(std::string_view alias, std::string_view table) const {
        if (!db_) return false;
        Stmt stmt(prepare(db_, ("SELECT 1 FROM " + std::string(alias) +
                                ".sqlite_master WHERE type IN ('table','view') AND name=?")
                                   .c_str()));
        bind_text(stmt.get(), 1, table);
        return SqliteApi::get().step(stmt.get()) == SQLITE_ROW;
    }

    sqlite3* db() const noexcept { return db_; }

private:
    sqlite3* db_ = nullptr;
};

std::string json_string(std::string_view s) { return "\"" + json_escape(s) + "\""; }

std::string clip_text(std::string_view s, size_t max_chars) {
    if (s.size() <= max_chars) return std::string(s);
    std::string out(s.substr(0, max_chars));
    out += "...[truncated]";
    return out;
}

std::string like_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (const char c : s) {
        if (c == '%' || c == '_' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

/* control.db: task census plus daemon state. */
std::string read_control_status_ro(const std::string& db_path) {
    RoAttach ro;
    std::string why;
    if (!ro.attach(db_path, "control", &why)) return why;
    if (!ro.has_table("control", "tasks")) return "NODATA:control-tasks-table-absent";

    std::string out = "{\"source\":\"control.db\",\"tasks\":{";
    bool first = true;
    {
        Stmt stmt(prepare(ro.db(),
            "SELECT status, COUNT(*) FROM control.tasks GROUP BY status ORDER BY status"));
        while (SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
            if (!first) out.push_back(',');
            first = false;
            out += json_string(column_text(stmt.get(), 0));
            out.push_back(':');
            out += std::to_string(SqliteApi::get().column_int64(stmt.get(), 1));
        }
    }
    out += "},\"daemon_state\":{";
    first = true;
    if (ro.has_table("control", "daemon_state")) {
        Stmt stmt(prepare_optional(ro.db(),
            "SELECT key, value FROM control.daemon_state ORDER BY key"));
        while (stmt.get() && SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
            if (!first) out.push_back(',');
            first = false;
            out += json_string(column_text(stmt.get(), 0));
            out.push_back(':');
            out += json_string(clip_text(column_text(stmt.get(), 1), 120));
        }
    }
    out += "}}";
    return out;
}

/* control.db: failed/conflicted tasks and failure events. */
std::string read_failures_ro(const std::string& db_path, size_t limit) {
    RoAttach ro;
    std::string why;
    if (!ro.attach(db_path, "control", &why)) return why;
    if (!ro.has_table("control", "tasks")) return "NODATA:control-tasks-table-absent";

    const std::string lim = std::to_string(limit == 0 ? 8 : limit);
    std::string out = "{\"source\":\"control.db\",\"failed_tasks\":[";
    bool first = true;
    {
        Stmt stmt(prepare_optional(ro.db(),
            ("SELECT task_id, phase, status, target_path, attempts FROM control.tasks "
             "WHERE status IN ('FAILED','CONFLICT','NCR_FILED') "
             "ORDER BY updated_ns DESC LIMIT " + lim).c_str()));
        if (!stmt.get()) return "NODATA:control-tasks-schema-mismatch";
        while (SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
            if (!first) out.push_back(',');
            first = false;
            out += "{\"task_id\":" + json_string(column_text(stmt.get(), 0));
            out += ",\"phase\":" + json_string(column_text(stmt.get(), 1));
            out += ",\"status\":" + json_string(column_text(stmt.get(), 2));
            out += ",\"target_path\":" + json_string(column_text(stmt.get(), 3));
            out += ",\"attempts\":" + std::to_string(SqliteApi::get().column_int64(stmt.get(), 4));
            out.push_back('}');
        }
    }
    out += "],\"events\":[";
    first = true;
    if (ro.has_table("control", "events")) {
        Stmt stmt(prepare_optional(ro.db(),
            ("SELECT event_kind, ts_ns FROM control.events WHERE event_kind LIKE '%FAIL%' "
             "ORDER BY ts_ns DESC LIMIT " + lim).c_str()));
        while (stmt.get() && SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
            if (!first) out.push_back(',');
            first = false;
            out += "{\"event_kind\":" + json_string(column_text(stmt.get(), 0));
            out += ",\"ts_ns\":" + std::to_string(SqliteApi::get().column_int64(stmt.get(), 1));
            out.push_back('}');
        }
    }
    out += "]}";
    return out;
}

/* control.db: one task by id, or a typed absence. */
std::string read_task_ro(const std::string& db_path, std::string_view task_id) {
    RoAttach ro;
    std::string why;
    if (!ro.attach(db_path, "control", &why)) return why;
    if (!ro.has_table("control", "tasks")) return "NODATA:control-tasks-table-absent";

    Stmt stmt(prepare_optional(ro.db(),
        "SELECT task_id, phase, status, target_path, attempts, result_sha256 "
        "FROM control.tasks WHERE task_id=?"));
    if (!stmt.get()) return "NODATA:control-tasks-schema-mismatch";
    bind_text(stmt.get(), 1, task_id);
    if (SqliteApi::get().step(stmt.get()) != SQLITE_ROW) {
        return "NODATA:task-absent (" + std::string(task_id) + ")";
    }
    std::string out = "{\"task_id\":" + json_string(column_text(stmt.get(), 0));
    out += ",\"phase\":" + json_string(column_text(stmt.get(), 1));
    out += ",\"status\":" + json_string(column_text(stmt.get(), 2));
    out += ",\"target_path\":" + json_string(column_text(stmt.get(), 3));
    out += ",\"attempts\":" + std::to_string(SqliteApi::get().column_int64(stmt.get(), 4));
    out += ",\"result_sha256\":" + json_string(column_text(stmt.get(), 5));
    out.push_back('}');
    return out;
}

/* goals.db: goal state census and prerequisite backlog. */
std::string read_goals_summary_ro(const std::string& db_path) {
    RoAttach ro;
    std::string why;
    if (!ro.attach(db_path, "goals", &why)) return why;
    if (!ro.has_table("goals", "goals")) return "NODATA:goals-table-absent";

    std::string out = "{\"source\":\"goals.db\",\"states\":{";
    bool first = true;
    {
        Stmt stmt(prepare_optional(ro.db(),
            "SELECT COALESCE(state,'unknown'), COUNT(*) FROM goals.goals GROUP BY 1 ORDER BY 1"));
        if (!stmt.get()) return "NODATA:goals-schema-mismatch";
        while (SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
            if (!first) out.push_back(',');
            first = false;
            out += json_string(column_text(stmt.get(), 0));
            out.push_back(':');
            out += std::to_string(SqliteApi::get().column_int64(stmt.get(), 1));
        }
    }
    out += "},\"prerequisites\":{";
    first = true;
    {
        Stmt stmt(prepare_optional(ro.db(),
            "SELECT CASE WHEN prerequisite_done=0 THEN 'open' ELSE 'done' END, COUNT(*) "
            "FROM goals.goals WHERE prerequisite_goal_id IS NOT NULL "
            "AND prerequisite_goal_id <> '' GROUP BY 1 ORDER BY 1"));
        while (stmt.get() && SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
            if (!first) out.push_back(',');
            first = false;
            out += json_string(column_text(stmt.get(), 0));
            out.push_back(':');
            out += std::to_string(SqliteApi::get().column_int64(stmt.get(), 1));
        }
    }
    out += "}}";
    return out;
}

/* project_memory.db: bounded record recall (never a fabricated answer). */
std::string read_project_memory_ro(const std::string& db_path, std::string_view query,
                                   size_t limit) {
    RoAttach ro;
    std::string why;
    if (!ro.attach(db_path, "memory", &why)) return why;
    if (!ro.has_table("memory", "records")) return "NODATA:memory-records-table-absent";

    const std::string lim = std::to_string(limit == 0 ? 5 : limit);
    std::string sql = "SELECT role, source, ts_ms, text FROM memory.records";
    if (!query.empty()) sql += " WHERE text LIKE ? ESCAPE '\\'";
    sql += " ORDER BY ts_ms DESC LIMIT " + lim;

    Stmt stmt(prepare_optional(ro.db(), sql.c_str()));
    if (!stmt.get()) return "NODATA:memory-schema-mismatch";
    if (!query.empty()) {
        const std::string pattern = "%" + like_escape(query) + "%";
        bind_text(stmt.get(), 1, pattern);
    }

    std::string out = "{\"source\":\"project_memory.db\",\"query\":";
    out += json_string(query);
    out += ",\"records\":[";
    bool first = true;
    while (SqliteApi::get().step(stmt.get()) == SQLITE_ROW) {
        if (!first) out.push_back(',');
        first = false;
        const std::string raw_text = column_text(stmt.get(), 3);
        /* Memory rows are agent history: screen before the text is recalled
         * into a conversation.  A quarantined row keeps only the framed block
         * and its typed U08 reason; a benign row is byte-identical. */
        const ScreenedText recalled =
            screen_external(cyber::fortress::TrustOrigin::IngestedAgentHistory, raw_text);
        out += "{\"role\":" + json_string(column_text(stmt.get(), 0));
        out += ",\"source\":" + json_string(column_text(stmt.get(), 1));
        out += ",\"ts_ms\":" + std::to_string(SqliteApi::get().column_int64(stmt.get(), 2));
        out += ",\"text\":";
        out += json_string(recalled.quarantined ? recalled.framed : clip_text(raw_text, 200));
        if (recalled.quarantined) out += ",\"u08\":" + json_string(recalled.reason);
        out.push_back('}');
    }
    out += "]}";
    return out;
}

/* ============================================================================
 * 3d. Grounded open-ended turn (Intent::Unknown)
 *
 * The deterministic harness owns retrieval and grounding; the model is a
 * bounded leaf synthesizer reached through an injected provider callback (in
 * production: ProviderPool). An answer is only rendered as FACT when it cites
 * a MAG node the harness actually retrieved. No provider -> no answer; no MAG
 * -> no answer; an invented citation -> no answer. `# Response annotations:`
 * is parsed, preserved and bound to typed anchors (receipt sha, file:line).
 * ============================================================================ */

struct MagCitation {
    std::string node_id;
    std::string name;
    std::string kind;
};

struct GroundingSources {
    std::function<std::string(std::string_view)>           provider;
    std::function<std::vector<std::string>(std::string_view)> mag_lookup;
    std::function<std::vector<std::string>(std::string_view)> memory_lookup;
    std::string                                           mag_json_path;
    std::function<std::string(std::string_view)>           critique_transport;
};

struct PipelineCounterState {
    std::mutex               mutex;
    GroundingPipelineCounters counters;
};

PipelineCounterState& pipeline_counter_state() {
    static PipelineCounterState state;
    return state;
}

void pipeline_inc(uint64_t GroundingPipelineCounters::*field) {
    PipelineCounterState& state = pipeline_counter_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    ++(state.counters.*field);
}

void pipeline_add_anchors(uint64_t n) {
    PipelineCounterState& state = pipeline_counter_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.counters.grounded_anchor_citations += n;
}

std::mutex& grounding_mutex() {
    static std::mutex m;
    return m;
}

GroundingSources& grounding_sources() {
    static GroundingSources sources;
    return sources;
}

GroundingSources snapshot_grounding_sources() {
    std::lock_guard<std::mutex> lock(grounding_mutex());
    return grounding_sources();
}

std::vector<std::string> query_tokens(std::string_view query) {
    static constexpr const char* kStop[] = {
        "the", "and", "for", "with", "that", "this", "what", "where", "when", "why",
        "how",  "does", "did", "from", "into", "about", "can", "you", "are", "was",
        "were", "has", "have", "not", "its", "all", "any"};
    std::vector<std::string> out;
    std::string cur;
    auto flush = [&out, &cur] {
        if (cur.size() >= 3) {
            bool stop = false;
            for (const char* word : kStop) {
                if (cur == word) { stop = true; break; }
            }
            if (!stop) out.push_back(cur);
        }
        cur.clear();
    };
    for (const char c : query) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_') {
            cur.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        } else {
            flush();
        }
    }
    flush();
    return out;
}

/* Default MAG source: the workspace MAG JSON on disk (read-only). */
std::vector<MagCitation> mag_lookup_from_json(const std::string& path, std::string_view query) {
    std::ifstream in(path);
    if (!in) return {};
    std::ostringstream buf;
    buf << in.rdbuf();

    std::string err;
    const cyber::arch::MacroArchGraph graph =
        cyber::arch::MacroArchGraph::from_json(buf.str(), &err);
    if (!err.empty() || graph.empty()) return {};

    const std::vector<std::string> tokens = query_tokens(query);
    if (tokens.empty()) return {};

    struct Scored {
        int                              score = 0;
        const cyber::arch::Node*         node  = nullptr;
    };
    std::vector<Scored> hits;
    for (const cyber::arch::Node* node : graph.nodes()) {
        const std::string id_low   = to_lower(node->id);
        const std::string name_low = to_lower(node->name);
        int score = 0;
        for (const auto& token : tokens) {
            if (id_low.find(token) != std::string::npos) score += 2;
            else if (name_low.find(token) != std::string::npos) ++score;
        }
        if (score > 0) hits.push_back(Scored{score, node});
    }
    std::sort(hits.begin(), hits.end(), [](const Scored& a, const Scored& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.node->id < b.node->id;
    });

    std::vector<MagCitation> out;
    for (const auto& hit : hits) {
        if (out.size() >= 8) break;
        out.push_back(MagCitation{hit.node->id, hit.node->name,
                                  cyber::arch::node_kind_name(hit.node->kind)});
    }
    return out;
}

std::vector<MagCitation> resolve_citations(std::string_view input) {
    const GroundingSources sources = snapshot_grounding_sources();
    std::vector<MagCitation> out;
    auto add = [&out](MagCitation citation) {
        for (const auto& existing : out) {
            if (existing.node_id == citation.node_id) return;
        }
        out.push_back(std::move(citation));
    };
    if (sources.mag_lookup) {
        for (const auto& id : sources.mag_lookup(input)) {
            if (!id.empty()) add(MagCitation{id, {}, {}});
        }
    } else {
        const std::string path =
            sources.mag_json_path.empty() ? std::string(".cyber/mag.json") : sources.mag_json_path;
        for (auto& citation : mag_lookup_from_json(path, input)) add(std::move(citation));
    }
    /* UniversalMemory is an injected recall, never opened here: the caller
     * owns the store handle. Its units are cited with [MEM:<unit_id>]. */
    if (sources.memory_lookup) {
        for (const auto& id : sources.memory_lookup(input)) {
            if (!id.empty()) add(MagCitation{id, {}, "universal-memory"});
        }
    }
    return out;
}

constexpr std::string_view kAnnotationsMarker = "# Response annotations:";

size_t find_annotations_marker(std::string_view text) {
    size_t pos = text.find(kAnnotationsMarker);
    while (pos != std::string_view::npos) {
        if (pos == 0 || text[pos - 1] == '\n') return pos;
        pos = text.find(kAnnotationsMarker, pos + 1);
    }
    return std::string_view::npos;
}

bool parse_uint(std::string_view s, uint32_t* out) {
    if (s.empty() || s.size() > 9) return false;
    uint32_t value = 0;
    for (const char c : s) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        value = value * 10 + static_cast<uint32_t>(c - '0');
    }
    *out = value;
    return true;
}

void note_span(std::string_view start, std::string_view end, uint32_t* line_start,
               uint32_t* line_end) {
    uint32_t a = 0;
    uint32_t b = 0;
    if (!parse_uint(start, &a) || a == 0) return;
    if (!parse_uint(end, &b)) b = a;
    if (b < a) b = a;
    *line_start = a;
    *line_end   = b;
}

/* Recognizes a 1-based inclusive line span in an annotation, in order:
 * "#L12-L18" / "#L12", "lines 12-18" / "line 12", and a ":12-18" / ":12" token
 * (the rightmost colon followed by digits). A path:line annotation therefore
 * carries a one-line span. 0/0 means the annotation names no span. */
void extract_line_span(std::string_view text, uint32_t* line_start, uint32_t* line_end) {
    *line_start = 0;
    *line_end   = 0;

    auto digits_dash = [](std::string_view rest) {
        size_t stop = 0;
        while (stop < rest.size() &&
               (std::isdigit(static_cast<unsigned char>(rest[stop])) || rest[stop] == '-')) {
            ++stop;
        }
        return rest.substr(0, stop);
    };

    const size_t hash = text.rfind("#L");
    if (hash != std::string_view::npos) {
        const std::string_view rest = text.substr(hash + 2);
        const size_t dash = rest.find('-');
        if (dash != std::string_view::npos && dash + 2 < rest.size() && rest[dash + 1] == 'L') {
            note_span(rest.substr(0, dash), rest.substr(dash + 2), line_start, line_end);
        } else {
            note_span(digits_dash(rest), {}, line_start, line_end);
        }
        if (*line_start != 0) return;
    }

    size_t at = text.rfind("lines ");
    size_t off = 6;
    if (at == std::string_view::npos) {
        at  = text.rfind("line ");
        off = 5;
    }
    if (at != std::string_view::npos) {
        const std::string_view rest = digits_dash(text.substr(at + off));
        const size_t dash = rest.find('-');
        if (dash != std::string_view::npos) {
            note_span(rest.substr(0, dash), rest.substr(dash + 1), line_start, line_end);
        } else {
            note_span(rest, {}, line_start, line_end);
        }
        if (*line_start != 0) return;
    }

    for (size_t colon = text.rfind(':'); colon != std::string_view::npos;
         colon = colon == 0 ? std::string_view::npos : text.rfind(':', colon - 1)) {
        std::string_view rest = text.substr(colon + 1);
        while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.front()))) {
            rest.remove_prefix(1);
        }
        rest = digits_dash(rest);
        if (rest.empty()) continue;
        const size_t dash = rest.find('-');
        if (dash != std::string_view::npos) {
            note_span(rest.substr(0, dash), rest.substr(dash + 1), line_start, line_end);
        } else {
            note_span(rest, {}, line_start, line_end);
        }
        return;
    }
}

/* One annotation line -> {key, value, span}. The key/value separator is a
 * colon followed by whitespace, so a path:line prefix stays in the key
 * ("src/x.cpp:42: bounded read"). A bare-word:value form is also accepted
 * ("receipt:abc") while a path colon never splits. */
ResponseAnnotation parse_annotation_line(std::string_view line) {
    ResponseAnnotation out;
    std::string_view v = trim_view(line);
    while (!v.empty() && (v.front() == '-' || v.front() == '*' || v.front() == '+')) {
        v.remove_prefix(1);
        v = trim_view(v);
    }
    if (v.empty()) return out;

    size_t sep = std::string_view::npos;
    for (size_t i = 0; i + 1 < v.size(); ++i) {
        if (v[i] == ':' && (v[i + 1] == ' ' || v[i + 1] == '\t')) {
            sep = i;
            break;
        }
    }
    std::string_view key;
    std::string_view value;
    if (sep != std::string_view::npos) {
        key   = trim_view(v.substr(0, sep));
        value = trim_view(v.substr(sep + 1));
    } else {
        const size_t colon = v.find(':');
        if (colon != std::string_view::npos && colon > 0) {
            const std::string_view head = v.substr(0, colon);
            bool bare_word = true;
            for (const char c : head) {
                if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-')) {
                    bare_word = false;
                    break;
                }
            }
            if (bare_word) {
                key   = head;
                value = trim_view(v.substr(colon + 1));
            }
        }
        if (key.empty()) value = v;
    }
    out.key   = std::string(key);
    out.value = std::string(value);
    extract_line_span(out.value, &out.line_start, &out.line_end);
    if (out.line_start == 0) extract_line_span(out.key, &out.line_start, &out.line_end);
    return out;
}

/* Every `<open><id>]` marker in `text` (open = "[MAG:" or "[MEM:"). */
std::vector<std::string> collect_markers(std::string_view text, std::string_view open) {
    std::vector<std::string> out;
    size_t pos = text.find(open);
    while (pos != std::string_view::npos) {
        const size_t start = pos + open.size();
        const size_t close = text.find(']', start);
        if (close == std::string_view::npos) break;
        out.emplace_back(text.substr(start, close - start));
        pos = text.find(open, close + 1);
    }
    return out;
}

/* The first claim sentence that carries no [MAG:...] or [MEM:...] citation of
 * its own, or an empty string when every claim names its evidence. A sentence
 * is a claim when it has at least one alphanumeric character. Splitting matches
 * `ground`: '.', '!' or '?' at a whitespace/end boundary, plus a newline. */
std::string first_uncited_claim(std::string_view body) {
    size_t start = 0;
    for (size_t i = 0; i <= body.size(); ++i) {
        bool boundary = i == body.size();
        if (!boundary) {
            const char c = body[i];
            if (c == '\n') {
                boundary = true;
            } else if (c == '.' || c == '!' || c == '?') {
                boundary = (i + 1 == body.size()) ||
                           std::isspace(static_cast<unsigned char>(body[i + 1]));
            }
        }
        if (!boundary) continue;
        const std::string sentence = trim(body.substr(start, i - start));
        start = i + 1;
        bool has_content = false;
        for (const char c : sentence) {
            if (std::isalnum(static_cast<unsigned char>(c))) {
                has_content = true;
                break;
            }
        }
        if (!has_content) continue;
        if (collect_markers(sentence, "[MAG:").empty() &&
            collect_markers(sentence, "[MEM:").empty()) {
            return sentence;
        }
    }
    return {};
}

std::vector<Anchor> anchors_from_response_annotations(
    const std::vector<ResponseAnnotation>& annotations) {
    std::vector<Anchor> out;
    auto add = [&out](Anchor::Kind kind, const std::string& value) {
        if (value.empty()) return;
        for (const auto& existing : out) {
            if (existing.kind == kind && existing.value == value) return;
        }
        out.push_back(Anchor{kind, value});
    };
    for (const auto& annotation : annotations) {
        for (const std::string* field : {&annotation.key, &annotation.value}) {
            /* Any 64-hex token is a receipt sha, even inside a span suffix. */
            std::string run;
            for (size_t i = 0; i <= field->size(); ++i) {
                const char c = i < field->size() ? (*field)[i] : ' ';
                if (std::isxdigit(static_cast<unsigned char>(c))) {
                    run.push_back(c);
                } else {
                    if (run.size() == 64) add(Anchor::Kind::ReceiptSha, run);
                    run.clear();
                }
            }
            /* path:line (or path:start-end) is a file anchor; the span stays
             * part of the value so the binding survives a round-trip. */
            const size_t colon = field->rfind(':');
            if (colon != std::string::npos && colon + 1 < field->size() &&
                std::isdigit(static_cast<unsigned char>((*field)[colon + 1]))) {
                const std::string_view path = std::string_view(*field).substr(0, colon);
                if (path.find('/') != std::string_view::npos ||
                    path.find('.') != std::string_view::npos) {
                    bool digits_and_dash = true;
                    for (size_t i = colon + 1; i < field->size(); ++i) {
                        const char c = (*field)[i];
                        if (!std::isdigit(static_cast<unsigned char>(c)) && c != '-') {
                            digits_and_dash = false;
                            break;
                        }
                    }
                    if (digits_and_dash) add(Anchor::Kind::FileLine, *field);
                }
            }
        }
    }
    return out;
}

std::vector<ResponseAnnotation> parse_response_annotations(std::string_view block) {
    std::vector<ResponseAnnotation> out;
    size_t pos = 0;
    while (pos <= block.size()) {
        const size_t nl = block.find('\n', pos);
        const std::string_view line =
            block.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
        if (trim_view(line) != kAnnotationsMarker) {
            ResponseAnnotation annotation = parse_annotation_line(line);
            if (!annotation.key.empty() || !annotation.value.empty()) {
                out.push_back(std::move(annotation));
            }
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return out;
}

ParsedResponse parse_response(std::string_view response) {
    ParsedResponse out;
    const size_t marker = find_annotations_marker(response);
    if (marker == std::string_view::npos) {
        out.body = trim(response);
        return out;
    }
    out.body = trim(response.substr(0, marker));
    out.annotations =
        parse_response_annotations(response.substr(marker + kAnnotationsMarker.size()));
    out.has_annotations = true;
    return out;
}

std::string render_response_annotations(const std::vector<ResponseAnnotation>& annotations) {
    std::string out(kAnnotationsMarker);
    out.push_back('\n');
    for (size_t i = 0; i < annotations.size(); ++i) {
        const ResponseAnnotation& annotation = annotations[i];
        out += "- ";
        if (!annotation.key.empty()) {
            out += annotation.key;
            out += ": ";
        }
        std::string value = annotation.value;
        uint32_t key_start = 0;
        uint32_t key_end = 0;
        uint32_t value_start = 0;
        uint32_t value_end = 0;
        extract_line_span(annotation.key, &key_start, &key_end);
        extract_line_span(value, &value_start, &value_end);
        const bool carried =
            (key_start != 0 && key_start == annotation.line_start) ||
            (value_start != 0 && value_start == annotation.line_start);
        if (annotation.line_start != 0 && !carried) {
            value += ":" + std::to_string(annotation.line_start);
            if (annotation.line_end > annotation.line_start) {
                value += "-" + std::to_string(annotation.line_end);
            }
        }
        out += value;
        if (i + 1 != annotations.size()) out.push_back('\n');
    }
    return out;
}

struct GroundedTurn {
    std::string         text;
    RenderClass         render_class = RenderClass::NoData;
    std::vector<Anchor> anchors;
    std::vector<ResponseAnnotation> annotations;
    std::string         reason;
};

GroundedTurn ground_unknown_turn_impl(std::string_view input, std::string_view context = {}) {
    GroundedTurn turn;
    pipeline_inc(&GroundingPipelineCounters::turns);
    if (trim_view(input).empty()) {
        turn.text   = "NODATA:no-input";
        turn.reason = "no-input";
        pipeline_inc(&GroundingPipelineCounters::no_input);
        return turn;
    }

    const GroundingSources sources = snapshot_grounding_sources();
    if (!sources.provider) {
        /* A model turn that is not wired is typed absence, never a canned
         * reply: the old `model-turn-not-wired` suffix is gone. */
        turn.text   = "NODATA:no-provider-available";
        turn.reason = "no-provider";
        pipeline_inc(&GroundingPipelineCounters::provider_absent);
        return turn;
    }

    const std::vector<MagCitation> citations = resolve_citations(input);
    if (citations.empty()) {
        turn.text   = "NODATA:mag-absent";
        turn.reason = "mag-absent";
        pipeline_inc(&GroundingPipelineCounters::mag_absent);
        return turn;
    }

    std::string prompt = "operator: ";
    prompt.append(input);
    if (!context.empty()) {
        /* Resumed conversation: earlier turns are context, never evidence.
         * Only the citations offered below may be cited. */
        prompt += "\nConversation so far (oldest first; context only, do not cite it):\n";
        prompt += context;
    }
    prompt += "\nMAG citations (cite exactly as [MAG:<node_id>]):\n";
    for (const auto& citation : citations) {
        if (citation.kind == "universal-memory") continue;
        prompt += "- [MAG:";
        prompt += citation.node_id;
        prompt.push_back(']');
        if (!citation.kind.empty()) { prompt.push_back(' '); prompt += citation.kind; }
        if (!citation.name.empty()) { prompt.push_back(' '); prompt += citation.name; }
        prompt.push_back('\n');
    }
    prompt += "UniversalMemory citations (cite exactly as [MEM:<unit_id>]):\n";
    for (const auto& citation : citations) {
        if (citation.kind != "universal-memory") continue;
        prompt += "- [MEM:";
        prompt += citation.node_id;
        prompt.push_back(']');
        if (!citation.name.empty()) { prompt.push_back(' '); prompt += citation.name; }
        prompt.push_back('\n');
    }

    const std::string response = sources.provider(prompt);
    if (response.empty()) {
        turn.text   = "NODATA:provider-empty";
        turn.reason = "provider-empty";
        pipeline_inc(&GroundingPipelineCounters::provider_empty);
        return turn;
    }
    if (response.rfind("NODATA:", 0) == 0) {
        turn.text   = response;
        turn.reason = "provider-nodata";
        pipeline_inc(&GroundingPipelineCounters::provider_nodata);
        /* Abort is its own outcome: the typed reason is persisted, the answer
         * is not. A bare token is completed with the transport code the stream
         * layer reports, so the rendered and the durable reason agree. */
        if (response.find("stream-aborted") != std::string::npos ||
            response.find("stream_aborted") != std::string::npos) {
            turn.reason = "stream-aborted";
            if (response == "NODATA:stream-aborted") {
                turn.text = "NODATA:stream-aborted:ETransport:stream_aborted";
            }
        }
        return turn;
    }

    const ParsedResponse parsed = parse_response(response);
    const std::string& body = parsed.body;

    const std::vector<std::string> referenced_mag = collect_markers(body, "[MAG:");
    const std::vector<std::string> referenced_mem = collect_markers(body, "[MEM:");
    auto known = [&citations](const std::string& id) {
        for (const auto& citation : citations) {
            if (citation.node_id == id) return true;
        }
        return false;
    };
    for (const auto& id : referenced_mag) {
        if (!known(id)) {
            /* An invented citation is never accepted as grounded. Keep the
             * typed citation refusal and expose the generated body only as a
             * labelled HYPOTHESIS so the model's prose/code remains usable
             * without laundering the invalid citation as evidence. */
            turn.text   = "NODATA:citation-unknown:[MAG:" + id + "]";
            if (!body.empty()) turn.text += "\nHYPOTHESIS: " + body;
            turn.reason = "citation-unknown";
            turn.render_class = body.empty() ? RenderClass::NoData : RenderClass::Hypothesis;
            pipeline_inc(&GroundingPipelineCounters::citation_unknown);
            return turn;
        }
    }
    for (const auto& id : referenced_mem) {
        if (!known(id)) {
            turn.text   = "NODATA:citation-unknown:[MEM:" + id + "]";
            if (!body.empty()) turn.text += "\nHYPOTHESIS: " + body;
            turn.reason = "citation-unknown";
            turn.render_class = body.empty() ? RenderClass::NoData : RenderClass::Hypothesis;
            pipeline_inc(&GroundingPipelineCounters::citation_unknown);
            return turn;
        }
    }

    bool hypothesis = body.rfind("HYPOTHESIS:", 0) == 0;
    for (const auto& annotation : parsed.annotations) {
        if (to_lower(annotation.key + ":" + annotation.value).find("hypothesis") !=
            std::string::npos) {
            hypothesis = true;
        }
    }

    /* The citation list is itself an annotation: appended once, and only when
     * the model did not already provide one. */
    std::vector<ResponseAnnotation> annotations = parsed.annotations;
    const bool has_citation_annotation =
        std::any_of(annotations.begin(), annotations.end(), [](const ResponseAnnotation& a) {
            return to_lower(a.key) == "citations";
        });
    if (!has_citation_annotation && (!referenced_mag.empty() || !referenced_mem.empty())) {
        std::string cited;
        for (const auto& id : referenced_mag) {
            if (!cited.empty()) cited += ", ";
            cited += "MAG:" + id;
        }
        for (const auto& id : referenced_mem) {
            if (!cited.empty()) cited += ", ";
            cited += "MEM:" + id;
        }
        annotations.push_back(ResponseAnnotation{"citations", cited, 0, 0});
    }
    const std::string annotation_block = render_response_annotations(annotations);
    turn.annotations = annotations;

    if (referenced_mag.empty() && referenced_mem.empty()) {
        /* An uncited answer from the model is never presented as a FACT.
         * Keep the typed NODATA marker and expose the body explicitly as a
         * labelled HYPOTHESIS so open-ended writing, code and R&D drafts are
         * usable without silently laundering ungrounded claims as evidence. */
        turn.text = "NODATA:ungrounded-answer";
        if (!body.empty()) {
            turn.text += "\nHYPOTHESIS: " + body;
        }
        if (!annotations.empty()) turn.text += "\n" + annotation_block;
        turn.reason = "ungrounded-answer";
        turn.render_class = body.empty() ? RenderClass::NoData : RenderClass::Hypothesis;
        pipeline_inc(&GroundingPipelineCounters::ungrounded_answer);
        return turn;
    }

    /* A citation must name the claim it backs: every claim sentence needs its
     * own [MAG:...] or [MEM:...] marker. A cited answer whose first claim is
     * uncited is not grounded, even though a later sentence cites a real
     * node. Keep the body labelled HYPOTHESIS so partial citations cannot
     * pass as fully grounded facts while the generated content remains
     * visible and clearly marked unverified. */
    const std::string uncited = first_uncited_claim(body);
    if (!uncited.empty()) {
        turn.text = "NODATA:UNGROUNDED_FOR_CLAIM (no citation for: " +
                    clip_text(uncited, 120) + ")";
        if (!body.empty()) {
            turn.text += "\nHYPOTHESIS: " + body;
        }
        turn.reason = "UNGROUNDED_FOR_CLAIM";
        turn.render_class = body.empty() ? RenderClass::NoData : RenderClass::Hypothesis;
        pipeline_inc(&GroundingPipelineCounters::ungrounded_for_claim);
        return turn;
    }

    turn.text = body;
    turn.text.push_back('\n');
    turn.text += annotation_block;
    turn.render_class = hypothesis ? RenderClass::Hypothesis : RenderClass::Fact;

    for (const auto& id : referenced_mag) {
        turn.anchors.push_back(Anchor{Anchor::Kind::KgNode, id});
    }
    for (const auto& id : referenced_mem) {
        turn.anchors.push_back(Anchor{Anchor::Kind::KgNode, id});
    }
    for (const auto& anchor : anchors_from_response_annotations(parsed.annotations)) {
        bool duplicate = false;
        for (const auto& existing : turn.anchors) {
            if (existing.kind == anchor.kind && existing.value == anchor.value) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) turn.anchors.push_back(anchor);
    }
    if (turn.render_class == RenderClass::Hypothesis) {
        pipeline_inc(&GroundingPipelineCounters::grounded_hypothesis);
    } else {
        pipeline_inc(&GroundingPipelineCounters::grounded_fact);
    }
    pipeline_add_anchors(turn.anchors.size());
    return turn;
}

/* Injection points for the production caller (cyber_cli / cyberd). They live
 * here until the conversation header grows the fields, so the deterministic
 * router can consult them without changing its ABI. */
void bind_unknown_turn_provider(std::function<std::string(std::string_view)> provider) {
    std::lock_guard<std::mutex> lock(grounding_mutex());
    grounding_sources().provider = std::move(provider);
}

void bind_unknown_turn_mag_lookup(
    std::function<std::vector<std::string>(std::string_view)> lookup) {
    std::lock_guard<std::mutex> lock(grounding_mutex());
    grounding_sources().mag_lookup = std::move(lookup);
}

void bind_unknown_turn_memory_lookup(
    std::function<std::vector<std::string>(std::string_view)> lookup) {
    std::lock_guard<std::mutex> lock(grounding_mutex());
    grounding_sources().memory_lookup = std::move(lookup);
}

void bind_unknown_turn_mag_json(std::string path) {
    std::lock_guard<std::mutex> lock(grounding_mutex());
    grounding_sources().mag_json_path = std::move(path);
}

void bind_unknown_turn_critique_transport(
    std::function<std::string(std::string_view)> transport) {
    std::lock_guard<std::mutex> lock(grounding_mutex());
    grounding_sources().critique_transport = std::move(transport);
}

void bind_critique_transport(
    std::function<std::string(std::string_view)> transport) {
    bind_unknown_turn_critique_transport(std::move(transport));
}

bool critique_transport_bound() {
    std::lock_guard<std::mutex> lock(grounding_mutex());
    return static_cast<bool>(grounding_sources().critique_transport);
}

void unbind_unknown_turn_sources() {
    std::lock_guard<std::mutex> lock(grounding_mutex());
    grounding_sources() = GroundingSources{};
}

bool bind_unknown_turn_sources(UnknownTurnSources sources) {
    std::lock_guard<std::mutex> lock(grounding_mutex());
    GroundingSources& target = grounding_sources();
    target.provider      = std::move(sources.provider);
    target.mag_lookup    = std::move(sources.mag_lookup);
    target.memory_lookup = std::move(sources.memory_lookup);
    target.mag_json_path = std::move(sources.mag_json_path);
    target.critique_transport = std::move(sources.critique_transport);
    return static_cast<bool>(target.provider);
}

bool unknown_turn_sources_bound() {
    std::lock_guard<std::mutex> lock(grounding_mutex());
    return static_cast<bool>(grounding_sources().provider);
}

GroundingPipelineCounters grounding_pipeline_counters() {
    PipelineCounterState& state = pipeline_counter_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    return state.counters;
}

void reset_grounding_pipeline_counters() {
    PipelineCounterState& state = pipeline_counter_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.counters = GroundingPipelineCounters{};
}

/* Renders the grounded turn without touching the store. */
std::string ground_unknown_turn(std::string_view input) {
    return ground_unknown_turn_impl(input).text;
}

uint64_t compute_history_token_budget(uint64_t window_tokens,
                                      uint64_t reserve_tokens,
                                      double history_fraction) noexcept {
    if (window_tokens == 0) {
        return kDefaultHistoryTokenBudget;
    }
    const uint64_t effective_reserve =
        (reserve_tokens != 0)
            ? reserve_tokens
            : std::clamp<uint64_t>(window_tokens / 8, 1024, 65536);
    const uint64_t usable = (effective_reserve >= window_tokens)
                                ? (window_tokens / 2)
                                : (window_tokens - effective_reserve);
    if (usable == 0) {
        return 0;
    }
    const double frac = std::clamp(history_fraction, 0.05, 0.80);
    const uint64_t scaled = static_cast<uint64_t>(static_cast<double>(usable) * frac);
    return std::min(usable, std::max<uint64_t>(256, scaled));
}

uint64_t compute_history_token_budget(const cyber::ctxm::LimitRegistry& limits,
                                      std::string_view provider,
                                      std::string_view model,
                                      double history_fraction) {
    const cyber::ctxm::ProviderLimit row =
        limits.limit(std::string(provider), std::string(model));
    if (row.window_tokens == 0) {
        return kDefaultHistoryTokenBudget;
    }
    return compute_history_token_budget(row.window_tokens, row.reserve_tokens, history_fraction);
}

std::vector<Turn> filter_live_trunk_turns(const std::vector<Turn>& turns) {
    if (turns.empty()) return {};
    std::map<std::string, size_t> index_by_id;
    for (size_t i = 0; i < turns.size(); ++i) {
        if (!turns[i].id.empty()) index_by_id[turns[i].id] = i;
    }
    std::vector<bool> dead(turns.size(), false);
    for (size_t i = 0; i < turns.size(); ++i) {
        if (turns[i].intent != "branch_rollback") continue;
        size_t cur = i;
        for (size_t hops = 0; hops < turns.size(); ++hops) {
            dead[cur] = true;
            if (turns[cur].intent == "branch_fork") break;
            if (turns[cur].parent_id.empty()) break;
            const auto it = index_by_id.find(turns[cur].parent_id);
            if (it == index_by_id.end()) break;
            cur = it->second;
        }
    }
    std::vector<Turn> live;
    live.reserve(turns.size());
    for (size_t i = 0; i < turns.size(); ++i) {
        if (!dead[i]) live.push_back(turns[i]);
    }
    return live;
}

/* Prior turns of the same conversation as bounded prompt context. The turn
 * that carries the current question is not context: it is the question. Dead
 * (rolled-back) branches are excluded so they never poison trunk context. */
std::string history_context_for(const ConversationStore& store,
                                std::string_view conversation_id,
                                std::string_view input,
                                uint64_t window_tokens,
                                uint64_t reserve_tokens) {
    if (!store.has_conversation(conversation_id)) return {};
    std::vector<Turn> history = filter_live_trunk_turns(store.history(conversation_id));
    size_t count = history.size();
    if (count > 0 && history[count - 1].role == Role::Operator &&
        history[count - 1].text == std::string(input)) {
        --count;
    }
    history.resize(count);
    /* Compiled with a dynamic window-aware budget: never capped at the stale
     * 1024-token constant when a larger window is known. */
    const uint64_t budget = compute_history_token_budget(window_tokens, reserve_tokens);
    const size_t recent_turns =
        std::clamp<size_t>(static_cast<size_t>(budget / 512), 4, 32);
    const size_t max_chars =
        std::clamp<size_t>(static_cast<size_t>(budget / 2), 400, 16000);
    BoundedHistoryOptions options;
    options.token_budget           = budget;
    options.recent_keep            = recent_turns;
    options.max_turn_chars         = max_chars;
    options.summarize_over_budget  = false;
    return compile_bounded_history(history, options).prompt;
}

/* ============================================================================
 * 7-Stage Turn State Machine & Dual-Mode Talker-Reasoner
 * ============================================================================ */

const char* turn_stage_name(TurnStage stage) noexcept {
    switch (stage) {
        case TurnStage::S1_Classify:    return "S1_Classify";
        case TurnStage::S2_Forage:      return "S2_Forage";
        case TurnStage::S3_Compile:     return "S3_Compile";
        case TurnStage::S4_Execute:     return "S4_Execute";
        case TurnStage::S5_Verify:      return "S5_Verify";
        case TurnStage::S6_Consolidate: return "S6_Consolidate";
        case TurnStage::S7_Compact:     return "S7_Compact";
    }
    return "S1_Classify";
}

std::optional<TurnStage> parse_turn_stage(std::string_view name) noexcept {
    if (ieq(name, "S1_Classify") || ieq(name, "S1")) return TurnStage::S1_Classify;
    if (ieq(name, "S2_Forage") || ieq(name, "S2")) return TurnStage::S2_Forage;
    if (ieq(name, "S3_Compile") || ieq(name, "S3")) return TurnStage::S3_Compile;
    if (ieq(name, "S4_Execute") || ieq(name, "S4")) return TurnStage::S4_Execute;
    if (ieq(name, "S5_Verify") || ieq(name, "S5")) return TurnStage::S5_Verify;
    if (ieq(name, "S6_Consolidate") || ieq(name, "S6")) return TurnStage::S6_Consolidate;
    if (ieq(name, "S7_Compact") || ieq(name, "S7")) return TurnStage::S7_Compact;
    return std::nullopt;
}

const char* turn_mode_name(TurnMode mode) noexcept {
    switch (mode) {
        case TurnMode::ChatFast:        return "ChatFast";
        case TurnMode::ChatDeep:        return "ChatDeep";
        case TurnMode::ControlProposal: return "ControlProposal";
        case TurnMode::RndPhased:       return "RndPhased";
    }
    return "ChatFast";
}

std::optional<TurnMode> parse_turn_mode(std::string_view name) noexcept {
    if (ieq(name, "ChatFast") || ieq(name, "chat_fast")) return TurnMode::ChatFast;
    if (ieq(name, "ChatDeep") || ieq(name, "chat_deep")) return TurnMode::ChatDeep;
    if (ieq(name, "ControlProposal") || ieq(name, "control_proposal")) {
        return TurnMode::ControlProposal;
    }
    if (ieq(name, "RndPhased") || ieq(name, "rnd_phased")) return TurnMode::RndPhased;
    return std::nullopt;
}

bool is_valid_turn_transition(TurnStage from, TurnStage to) noexcept {
    switch (from) {
        case TurnStage::S1_Classify:    return to == TurnStage::S2_Forage;
        case TurnStage::S2_Forage:      return to == TurnStage::S3_Compile;
        case TurnStage::S3_Compile:     return to == TurnStage::S4_Execute;
        case TurnStage::S4_Execute:     return to == TurnStage::S5_Verify;
        case TurnStage::S5_Verify:
            return to == TurnStage::S6_Consolidate || to == TurnStage::S3_Compile;
        case TurnStage::S6_Consolidate: return to == TurnStage::S7_Compact;
        case TurnStage::S7_Compact:     return to == TurnStage::S1_Classify;
    }
    return false;
}

TurnStateMachine::TurnStateMachine(TurnMode mode,
                                   uint32_t delta_breaker_threshold) noexcept
    : mode_(mode), delta_breaker_(delta_breaker_threshold) {
    history_.push_back(stage_);
}

TurnStageTransition TurnStateMachine::advance_to(TurnStage next) {
    TurnStageTransition res;
    res.from = stage_;
    res.to   = next;
    if (!is_valid_turn_transition(stage_, next)) {
        res.ok = false;
        res.reason = std::string("RED:invalid-turn-transition:") + turn_stage_name(stage_) +
                     "->" + turn_stage_name(next);
        return res;
    }
    /* Plan 43: the S5 -> S3 repair edge is bounded by the state-delta breaker
     * and the S5 -> S6 adopt edge by the verifier-independence gate. */
    if (stage_ == TurnStage::S5_Verify && next == TurnStage::S3_Compile &&
        delta_breaker_.tripped()) {
        res.ok     = false;
        res.reason = "NODATA:delta-breaker-tripped:" +
                     std::to_string(delta_breaker_.n_stagnant());
        return res;
    }
    if (stage_ == TurnStage::S5_Verify && next == TurnStage::S6_Consolidate &&
        verifier_decision_.has_value() && !verifier_decision_->adopt_allowed) {
        res.ok     = false;
        res.reason = verifier_decision_->reason;
        return res;
    }
    stage_ = next;
    history_.push_back(stage_);
    res.ok     = true;
    res.reason = "OK";
    return res;
}

TurnStageTransition TurnStateMachine::handoff_to_rnd_phased(std::string_view proposal_card) {
    TurnStageTransition res;
    res.from = stage_;
    res.to   = stage_;
    if (trim_view(proposal_card).empty()) {
        res.ok     = false;
        res.reason = "NODATA:proposal-card-absent";
        return res;
    }
    if (mode_ != TurnMode::ControlProposal && mode_ != TurnMode::RndPhased) {
        res.ok     = false;
        res.reason = std::string("RED:invalid-turn-transition:handoff-requires-proposal-mode:") +
                     turn_mode_name(mode_);
        return res;
    }
    pending_proposal_card_ = std::string(proposal_card);
    mode_                  = TurnMode::RndPhased;
    res.ok                 = true;
    res.reason             = "OK";
    return res;
}

void TurnStateMachine::reset(TurnMode mode) {
    mode_  = mode;
    stage_ = TurnStage::S1_Classify;
    pending_proposal_card_.clear();
    history_.clear();
    history_.push_back(stage_);
    delta_breaker_.reset();
    verifier_decision_.reset();
}

DualModeTurnView format_dual_mode_turn(std::string_view raw_text,
                                       RenderClass render_class,
                                       const std::vector<Anchor>& anchors,
                                       const TurnRenderOptions& opts) {
    DualModeTurnView view;
    view.mode = opts.mode;

    std::ostringstream meta;
    meta << "mode=" << turn_mode_name(opts.mode)
         << " render_class=" << render_class_name(render_class)
         << " anchors=" << anchors.size();
    for (size_t i = 0; i < anchors.size(); ++i) {
        meta << (i == 0 ? " [" : ", ")
             << anchor_kind_name(anchors[i].kind) << ":" << anchors[i].value;
        if (i + 1 == anchors.size()) meta << "]";
    }
    view.grounding_meta = meta.str();

    if (opts.mode == TurnMode::ControlProposal) {
        view.has_proposal  = true;
        view.proposal_card = std::string(raw_text);
    }

    if (opts.show_grounding) {
        view.text = std::string(raw_text) + "\n[grounding: " + view.grounding_meta + "]";
    } else {
        view.text = std::string(raw_text);
    }
    return view;
}

/* ============================================================================
 * GitHarness-style Turn/Hypothesis Branching over the Turn DAG
 * ============================================================================ */

TurnBranch fork_turn_branch(ConversationStore& store,
                            std::string_view conversation_id,
                            std::string_view fork_turn_id,
                            std::string_view hypothesis) {
    if (!store.has_conversation(conversation_id)) {
        throw std::runtime_error("fork_turn_branch: unknown conversation");
    }
    if (!fork_turn_id.empty()) {
        const auto parent = store.get_turn(fork_turn_id);
        if (!parent || parent->conversation_id != conversation_id) {
            throw std::runtime_error("fork_turn_branch: fork turn missing in conversation");
        }
    }
    TurnBranch br;
    br.branch_id       = make_id("br");
    br.conversation_id = std::string(conversation_id);
    br.fork_turn_id    = std::string(fork_turn_id);
    br.hypothesis      = std::string(hypothesis);
    const Turn fork_turn = store.append_turn(
        conversation_id, fork_turn_id, Role::Controller,
        "BRANCH_FORK:" + br.branch_id + ":" + br.hypothesis,
        "branch_fork", {}, RenderClass::Hypothesis);
    br.tip_turn_id = fork_turn.id;
    br.turn_ids.push_back(fork_turn.id);
    return br;
}

std::string rollback_branch(ConversationStore& store,
                            TurnBranch& branch,
                            std::string_view reason) {
    if (branch.committed) {
        throw std::runtime_error("rollback_branch: cannot roll back committed branch");
    }
    if (!branch.rolled_back) {
        const Turn rb = store.append_turn(
            branch.conversation_id, branch.tip_turn_id, Role::Controller,
            "BRANCH_ROLLBACK:" + branch.branch_id + ":" + std::string(reason),
            "branch_rollback", {}, RenderClass::NoData);
        branch.tip_turn_id = rb.id;
        branch.turn_ids.push_back(rb.id);
        branch.active      = false;
        branch.rolled_back = true;
    }
    return branch.fork_turn_id;
}

Turn commit_branch(ConversationStore& store,
                   TurnBranch& branch,
                   std::string_view summary) {
    if (branch.rolled_back) {
        throw std::runtime_error("commit_branch: cannot commit rolled-back branch");
    }
    if (branch.committed) {
        throw std::runtime_error("commit_branch: branch already committed");
    }
    if (branch.turn_ids.empty()) {
        throw std::runtime_error("commit_branch: empty branch");
    }
    const Turn merged = store.append_turn(
        branch.conversation_id, branch.tip_turn_id, Role::Controller,
        "BRANCH_COMMIT:" + branch.branch_id + ":" + std::string(summary),
        "branch_commit", {}, RenderClass::Fact);
    branch.tip_turn_id = merged.id;
    branch.turn_ids.push_back(merged.id);
    branch.active    = false;
    branch.committed = true;
    return merged;
}

/* Contextual render that does not touch the store. */
std::string ground_unknown_turn_in_conversation(ConversationStore& store,
                                                std::string_view conversation_id,
                                                std::string_view input) {
    return ground_unknown_turn_impl(
               input, history_context_for(store, conversation_id, input))
        .text;
}

/* Renders AND records the grounded turn (citations become persisted anchors).
 * `parent_turn_id` empty means a root turn. Prior turns of the same
 * conversation are offered to the synthesizer as context, so a resumed
 * conversation_id continues the thread instead of starting from zero. */
std::string ground_unknown_turn_into(ConversationStore& store,
                                     std::string_view conversation_id,
                                     std::string_view parent_turn_id,
                                     std::string_view input) {
    const std::string turn_id =
        parent_turn_id.empty() ? make_id("trn") : answer_turn_id(parent_turn_id);
    return ground_unknown_turn_recorded(store, conversation_id, parent_turn_id, input, turn_id)
        .text;
}

const char* grounded_outcome_name(GroundedOutcome outcome) noexcept {
    switch (outcome) {
        case GroundedOutcome::Complete: return "COMPLETE";
        case GroundedOutcome::Aborted:  return "ABORTED";
        case GroundedOutcome::Failed:   return "FAILED";
        case GroundedOutcome::NoData:   return "NODATA";
    }
    return "NODATA";
}

std::string answer_turn_id(std::string_view parent_turn_id) {
    if (parent_turn_id.empty()) return {};
    return std::string(parent_turn_id) + ":answer";
}

namespace {

GroundedOutcome outcome_of(const GroundedTurn& turn) {
    if (turn.reason == "stream-aborted") return GroundedOutcome::Aborted;
    if (turn.reason.empty()) return GroundedOutcome::Complete;
    if (turn.reason == "provider-nodata" || turn.reason == "provider-empty" ||
        turn.reason == "finish-reason-length") {
        return GroundedOutcome::Failed;
    }
    /* Ungrounded/partially cited model text is preserved as a typed NoData
     * entry whose body is explicitly labelled HYPOTHESIS; the turn itself
     * completed without transport failure. */
    if (turn.render_class == RenderClass::Hypothesis &&
        (turn.reason == "ungrounded-answer" ||
         turn.reason == "UNGROUNDED_FOR_CLAIM" ||
         turn.reason == "citation-unknown")) {
        return GroundedOutcome::Complete;
    }
    return GroundedOutcome::NoData;
}

/* A token-bound cut is not a complete answer. The transport already reports
 * finish_reason="length"; it is turned into a typed reason here, before the
 * persistence decision, so a truncated turn can never be stored as COMPLETE.
 * No partial answer text survives (the same rule as an abort/failure). */
GroundedTurn apply_finish_reason(GroundedTurn turn, std::string_view finish_reason) {
    if (finish_reason == "length") {
        turn.text         = "NODATA:truncated:finish_reason=length";
        turn.reason       = "finish-reason-length";
        turn.render_class = RenderClass::NoData;
        turn.anchors.clear();
        turn.annotations.clear();
    }
    return turn;
}

TurnStatus status_of(GroundedOutcome outcome) {
    switch (outcome) {
        case GroundedOutcome::Complete: return TurnStatus::Complete;
        case GroundedOutcome::Aborted:  return TurnStatus::Interrupted;
        case GroundedOutcome::Failed:   return TurnStatus::Error;
        case GroundedOutcome::NoData:   return TurnStatus::Complete;
    }
    return TurnStatus::Error;
}

/* A failed or aborted turn keeps only its typed reason: the first line, no
 * body and no partial answer text. */
std::string typed_reason_text(const GroundedTurn& turn) {
    std::string_view text = turn.text;
    const size_t newline = text.find('\n');
    if (newline != std::string_view::npos) text = text.substr(0, newline);
    std::string reason = trim(text);
    /* A bare abort token is completed with the transport code the stream
     * layer reports, so the durable row is self-describing. */
    if (reason == "NODATA:stream-aborted") {
        reason = "NODATA:stream-aborted:ETransport:stream_aborted";
    }
    if (reason.rfind("NODATA:", 0) != 0 && reason.rfind("MODEL:", 0) != 0) {
        reason = "NODATA:" + (reason.empty() ? std::string("provider-failed") : reason);
    }
    return clip_text(reason, 512);
}

/* The persistence rule in one place. Acquires the conversation turn lock, so
 * it is safe from a caller that already owns it (recursive) and from one that
 * does not (the abort path in execute). */
GroundedTurnRecord persist_grounded_turn(ConversationStore& store,
                                         std::string_view conversation_id,
                                         std::string_view parent_turn_id,
                                         std::string_view intent,
                                         const GroundedTurn& turn,
                                         std::string_view turn_id) {
    if (turn_id.empty()) {
        throw std::invalid_argument("persist_grounded_turn: empty turn id");
    }
    GroundedTurnRecord record;
    record.turn_id  = std::string(turn_id);
    record.outcome  = outcome_of(turn);
    record.reason   = turn.reason;
    if (record.outcome == GroundedOutcome::Complete) {
        record.text         = turn.text;
        record.render_class = turn.render_class;
    } else {
        record.text         = typed_reason_text(turn);
        record.render_class = RenderClass::NoData;
        if (record.reason.empty()) record.reason = "typed-nodata";
    }

    if (!store.has_conversation(conversation_id)) return record;

    ConversationStore::TurnLock lock(store, conversation_id);
    record.duplicate = store.get_turn(record.turn_id).has_value();
    const std::vector<Anchor> anchors =
        record.outcome == GroundedOutcome::Complete ? turn.anchors : std::vector<Anchor>{};
    const Turn row = store.append_turn_once(record.turn_id, conversation_id, parent_turn_id,
                                            Role::Controller, record.text, intent, anchors,
                                            record.render_class, status_of(record.outcome));
    record.persisted = true;
    if (record.duplicate) {
        /* The first record wins: report what is actually stored, not what this
         * call would have written. */
        record.text         = row.text;
        record.render_class = row.render_class;
    }
    /* Annotations are durable state of a complete answer only: an aborted or
     * failed turn has no answer to annotate, and a duplicate must not rewrite
     * the first record. */
    if (!record.duplicate && record.outcome == GroundedOutcome::Complete &&
        !turn.annotations.empty()) {
        store.save_turn_annotations(row.id, turn.annotations, 0);
    }
    return record;
}

/* Self-review of a persisted Controller turn: the harness asks the bound
 * reviewer to critique its own answer with the artifact role-flipped to
 * Operator (dispatch_critique_turn), then persists the audit receipt in the
 * conversation ledger (persist_critique_receipt).  A missing reviewer is typed
 * absence, never a silent pass; a reviewer or ledger failure is recorded on the
 * record, never turned into a successful critique.  Runs under the caller's
 * turn lock, like the provider call that produced the turn. */
void critique_controller_turn(ConversationStore& store,
                              std::string_view conversation_id,
                              GroundedTurnRecord& record) {
    record.critique_reason = "NODATA:critique-transport-unbound";
    const GroundingSources sources = snapshot_grounding_sources();
    if (!sources.critique_transport) return;
    const std::optional<Turn> artifact = store.get_turn(record.turn_id);
    if (!artifact) {
        record.critique_reason = "NODATA:critique-artifact-missing";
        return;
    }
    if (artifact->role != Role::Controller) {
        record.critique_reason = "NODATA:critique-artifact-not-controller";
        return;
    }
    try {
        const CritiqueTurn critique =
            dispatch_critique_turn(*artifact, sources.critique_transport);
        const CritiqueReceipt row =
            persist_critique_receipt(store, conversation_id, critique);
        record.critique_persisted  = true;
        record.critique_receipt_id = row.id;
        record.critique_reason     = "OK";
    } catch (const std::exception& error) {
        record.critique_reason = std::string("NODATA:critique-failed:") + error.what();
    }
}

GroundedTurnRecord existing_record(const Turn& turn) {
    GroundedTurnRecord record;
    record.turn_id      = turn.id;
    record.text         = turn.text;
    record.render_class = turn.render_class;
    record.persisted    = true;
    record.duplicate    = true;
    const auto status   = parse_turn_status(turn.status);
    if (status == TurnStatus::Interrupted) {
        record.outcome = GroundedOutcome::Aborted;
        record.reason  = "stream-aborted";
    } else if (status == TurnStatus::Error) {
        record.outcome = GroundedOutcome::Failed;
        record.reason  = "provider-nodata";
    } else if (turn.render_class == RenderClass::NoData) {
        record.outcome = GroundedOutcome::NoData;
    } else {
        record.outcome = GroundedOutcome::Complete;
    }
    return record;
}

/* Shared body of the recorded-turn path. `finish_reason` is the transport's
 * canonical finish token; "length" downgrades the turn to a typed truncation
 * before anything is written. */
GroundedTurnRecord ground_unknown_turn_recorded_impl(ConversationStore& store,
                                                     std::string_view conversation_id,
                                                     std::string_view parent_turn_id,
                                                     std::string_view input,
                                                     std::string_view turn_id,
                                                     std::string_view finish_reason) {
    if (turn_id.empty()) {
        throw std::invalid_argument("ground_unknown_turn_recorded: empty turn id");
    }
    ConversationStore::TurnLock turn_lock(store, conversation_id);
    /* One logical turn, one row: a retry returns the first record and never
     * calls the provider again. */
    if (const auto existing = store.get_turn(turn_id)) return existing_record(*existing);

    GroundedTurn turn = ground_unknown_turn_impl(
        input, history_context_for(store, conversation_id, input));
    turn = apply_finish_reason(std::move(turn), finish_reason);
    GroundedTurnRecord record =
        persist_grounded_turn(store, conversation_id, parent_turn_id, "unknown", turn,
                              turn_id);
    if (record.persisted && !record.duplicate &&
        record.outcome == GroundedOutcome::Complete) {
        critique_controller_turn(store, conversation_id, record);
    }
    return record;
}

} // namespace

GroundedTurnRecord ground_unknown_turn_recorded(ConversationStore& store,
                                                std::string_view conversation_id,
                                                std::string_view parent_turn_id,
                                                std::string_view input,
                                                std::string_view turn_id) {
    return ground_unknown_turn_recorded_impl(store, conversation_id, parent_turn_id, input,
                                             turn_id, {});
}

/* ============================================================================
 * Intent router
 * ============================================================================ */

const char* intent_name(Intent intent) noexcept {
    switch (intent) {
        case Intent::Status:     return "status";
        case Intent::TaskLookup: return "task_lookup";
        case Intent::Sealed:     return "sealed";
        case Intent::Failures:   return "failures";
        case Intent::Pause:      return "pause";
        case Intent::Resume:     return "resume";
        case Intent::Approve:    return "approve";
        case Intent::Steer:      return "steer";
        case Intent::Dispatch:   return "dispatch";
        case Intent::Help:       return "help";
        case Intent::Unknown:    return "unknown";
    }
    return "unknown";
}

Intent classify(std::string_view input) noexcept {
    std::string normalized;
    normalized.reserve(input.size());
    for (char c : input) {
        if (c == '_') normalized.push_back(' ');
        else normalized.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }

    std::string_view v = trim_view(normalized);
    while (!v.empty() && v.front() == '/') {
        v.remove_prefix(1);
        v = trim_view(v);
    }
    if (v.empty()) return Intent::Unknown;

    const size_t sp = v.find(' ');
    const std::string_view first = (sp == std::string_view::npos) ? v : v.substr(0, sp);

    if (first == "status") return Intent::Status;
    if (first == "task" || first == "tasks") return Intent::TaskLookup;
    if (first == "sealed" || first == "seal") return Intent::Sealed;
    if (first == "failures" || first == "failure" || first == "fail" || first == "failed") {
        return Intent::Failures;
    }
    if (first == "pause") return Intent::Pause;
    if (first == "resume") return Intent::Resume;
    if (first == "approve") return Intent::Approve;
    if (first == "steer") return Intent::Steer;
    if (first == "dispatch") return Intent::Dispatch;
    if (first == "help" || first == "?") return Intent::Help;

    const bool why = v.find("why") != std::string_view::npos;
    const bool fail = v.find("fail") != std::string_view::npos;
    if (why && fail) return Intent::Failures;
    if (v.find("status") != std::string_view::npos) return Intent::Status;
    if (v.find("pause") != std::string_view::npos) return Intent::Pause;
    if (v.find("resume") != std::string_view::npos) return Intent::Resume;
    if (v.find("approve") != std::string_view::npos) return Intent::Approve;
    if (v.find("steer") != std::string_view::npos) return Intent::Steer;
    if (v.find("dispatch") != std::string_view::npos) return Intent::Dispatch;
    if (v.find("seal") != std::string_view::npos) return Intent::Sealed;
    if (fail) return Intent::Failures;
    if (v.find("task") != std::string_view::npos) return Intent::TaskLookup;
    if (v.find("help") != std::string_view::npos) return Intent::Help;
    return Intent::Unknown;
}

/* Explicit continuation directives a one-shot caller may prefix onto an
 * open-ended message (the `cyber chat` CLI has no resume flag):
 *
 *   conversation_id=<cnv_...>   continue that exact turn DAG (must exist)
 *   session_id=<key>            continue the persistent chat session (creates
 *                               the session on first use)
 *
 * The directives are stripped from the prompt. A caller that names neither
 * keeps its own conversation. An unknown conversation id is typed absence,
 * never a silently fabricated new conversation. */
struct ChatDirectives {
    std::string conversation_id;
    std::string session_id;
    std::string message;
    bool        any = false;
};

ChatDirectives parse_chat_directives(std::string_view input) {
    ChatDirectives out;
    std::string_view rest = input;
    while (true) {
        rest = trim_view(rest);
        const size_t sp = rest.find(' ');
        const std::string_view token = (sp == std::string_view::npos) ? rest : rest.substr(0, sp);
        if (token.rfind("conversation_id=", 0) == 0) {
            out.conversation_id = std::string(token.substr(16));
        } else if (token.rfind("session_id=", 0) == 0) {
            out.session_id = std::string(token.substr(11));
        } else {
            break;
        }
        out.any = true;
        rest = (sp == std::string_view::npos) ? std::string_view{} : rest.substr(sp + 1);
    }
    out.message = trim(rest);
    return out;
}

/* Read-only fallback for a status question: the live control DB and goals DB
 * when a path is supplied, a typed NODATA when it is absent. Never a zero that
 * reads as health. */
std::string read_only_status(const IntentContext& ctx) {
    if (ctx.control_db_path.empty() && ctx.goals_db_path.empty()) {
        return "NODATA:status-unavailable";
    }
    std::string out;
    out += ctx.control_db_path.empty() ? std::string("NODATA:control-db-absent")
                                      : read_control_status_ro(ctx.control_db_path);
    if (!ctx.goals_db_path.empty()) {
        out.push_back('\n');
        out += read_goals_summary_ro(ctx.goals_db_path);
    }
    return out;
}

std::string execute(Intent intent, IntentContext& ctx, std::string_view arg) {
    switch (intent) {
        case Intent::Status:
            if (ctx.status_json) return ctx.status_json();
            return read_only_status(ctx);
        case Intent::TaskLookup:
            if (ctx.task_lookup) return ctx.task_lookup(arg);
            if (!ctx.control_db_path.empty()) return read_task_ro(ctx.control_db_path, arg);
            return "NODATA:task-lookup-unavailable";
        case Intent::Sealed:
            return ctx.sealed_json ? ctx.sealed_json() : "NODATA:sealed-unavailable";
        case Intent::Failures:
            if (ctx.failures_json) return ctx.failures_json();
            if (!ctx.control_db_path.empty()) return read_failures_ro(ctx.control_db_path, 8);
            return "NODATA:failures-unavailable";
        case Intent::Help:
            return ctx.help_text ? ctx.help_text() : std::string(kDefaultHelp);

        case Intent::Pause:
        case Intent::Resume:
        case Intent::Approve:
        case Intent::Steer:
        case Intent::Dispatch: {
            const bool needs_arg = (intent == Intent::Approve ||
                                    intent == Intent::Steer ||
                                    intent == Intent::Dispatch);
            std::string card;
            RenderClass rc = RenderClass::Hypothesis;
            if (needs_arg && trim_view(arg).empty()) {
                card = std::string("NODATA:arg-absent (") + intent_name(intent) +
                       " requires an argument)";
                rc = RenderClass::NoData;
            } else {
                card = render_proposal(intent, arg);
            }

            if (ctx.store && !ctx.conversation_id.empty()) {
                Turn turn = ctx.store->append_turn(ctx.conversation_id, ctx.parent_turn_id,
                                                   Role::Controller, card, intent_name(intent),
                                                   {}, rc);
                ctx.parent_turn_id = turn.id;
            }
            return card;
        }

        case Intent::Unknown: {
            const ChatDirectives directives = parse_chat_directives(arg);
            const std::string message = directives.any ? directives.message : std::string(arg);
            if (ctx.store != nullptr && !ctx.conversation_id.empty() && directives.any) {
                if (message.empty()) return "NODATA:no-input";
                std::string target;
                if (!directives.conversation_id.empty()) {
                    if (!ctx.store->has_conversation(directives.conversation_id)) {
                        return "NODATA:conversation-id-unknown:" + directives.conversation_id;
                    }
                    target = directives.conversation_id;
                } else {
                    bool reused = false;
                    target = resume_chat_conversation(*ctx.store, directives.session_id,
                                                      "cyber chat", &reused);
                }
                const std::vector<Turn> history = ctx.store->history(target);
                const std::string parent = history.empty() ? std::string() : history.back().id;
                const Turn op = ctx.store->append_turn(target, parent, Role::Operator, message,
                                                       "unknown", {}, RenderClass::NoData);
                ctx.conversation_id = target;
                ctx.parent_turn_id  = op.id;
                if (!ctx.answer_turn_id.empty()) {
                    return ground_unknown_turn_recorded_impl(*ctx.store, target, op.id, message,
                                                             ctx.answer_turn_id,
                                                             ctx.finish_reason)
                        .text;
                }
                const GroundedTurn turn = ground_unknown_turn_impl(
                    message, history_context_for(*ctx.store, target, message));
                /* Legacy split: the caller appends the answer, except on abort
                 * where it deliberately writes nothing - then the typed abort
                 * reason is persisted here, once, under the shared turn id. */
                if (turn.reason == "stream-aborted") {
                    persist_grounded_turn(*ctx.store, target, op.id, "unknown", turn,
                                          answer_turn_id(op.id));
                }
                return turn.text;
            }
            if (ctx.store != nullptr && !ctx.conversation_id.empty()) {
                if (!ctx.answer_turn_id.empty()) {
                    return ground_unknown_turn_recorded_impl(*ctx.store, ctx.conversation_id,
                                                             ctx.parent_turn_id, message,
                                                             ctx.answer_turn_id,
                                                             ctx.finish_reason)
                        .text;
                }
                const GroundedTurn turn = ground_unknown_turn_impl(
                    message, history_context_for(*ctx.store, ctx.conversation_id, message));
                if (turn.reason == "stream-aborted") {
                    const std::string turn_id = ctx.parent_turn_id.empty()
                                                    ? make_id("trn")
                                                    : answer_turn_id(ctx.parent_turn_id);
                    persist_grounded_turn(*ctx.store, ctx.conversation_id, ctx.parent_turn_id,
                                          "unknown", turn, turn_id);
                }
                return turn.text;
            }
            return ground_unknown_turn(message);
        }
    }
    /* Unreachable today (the switch is exhaustive), but never the old
     * `model-turn-not-wired` placeholder: an unhandled intent is typed. */
    return "NODATA:intent-unhandled";
}

/* ============================================================================
 * Critique role-flip (self-correction illusion guard)
 * ============================================================================ */

CritiqueTurn make_critique_turn(const Turn& artifact) {
    CritiqueTurn out;
    out.original        = artifact;
    out.original_sha256 = cyber::core::sha256_hex(serialize_turn(artifact));
    out.reattributed    = artifact.role != Role::Operator;

    const std::string turn_ref = artifact.id.empty() ? std::string("anonymous") : artifact.id;
    out.marker = std::string(kCritiqueRoleFlipMarker) +
                 " artifact=operator-authored turn=" + turn_ref +
                 (out.reattributed ? " attribution=flipped" : " attribution=unchanged");

    /* Only the Operator label is emitted.  The source role survives solely in
     * `original` (and its SHA), never in the model-facing text. */
    out.prompt = out.marker + "\n" + role_name(Role::Operator) + ": " + artifact.text;
    if (out.prompt.empty() || out.prompt.back() != '\n') out.prompt.push_back('\n');
    out.prompt_sha256 = cyber::core::sha256_hex(out.prompt);
    return out;
}

CritiqueTurn dispatch_critique_turn(
    const Turn& artifact,
    const std::function<std::string(std::string_view)>& transport) {
    if (!transport) throw std::invalid_argument("critique transport is empty");
    CritiqueTurn receipt = make_critique_turn(artifact);
    (void)transport(receipt.prompt);
    return receipt;
}

CritiqueReceipt persist_critique_receipt(ConversationStore& store,
                                        std::string_view conversation_id,
                                        const CritiqueTurn& receipt) {
    const std::string turn_id = receipt.original.id.empty()
                                    ? std::string("anonymous")
                                    : receipt.original.id;
    return store.append_critique_receipt(conversation_id, turn_id, receipt.marker,
                                        receipt.original_sha256, receipt.prompt_sha256);
}

/* ============================================================================
 * Plan 43 loop guards (REQ-43-03/06/07/08/09)
 * ============================================================================ */

namespace {

void append_length_prefixed(std::string& out, std::string_view value) {
    out.push_back('\x1f');
    out += std::to_string(value.size());
    out.push_back(':');
    out.append(value);
}

} // namespace

/* --- REQ-43-07: state-delta convergence breaker --------------------------- */

namespace {

bool same_state_delta(const StateDeltaSample& a, const StateDeltaSample& b) noexcept {
    return a.failing_test_set_sha == b.failing_test_set_sha &&
           a.error_signature_sha == b.error_signature_sha &&
           a.file_state_sha == b.file_state_sha;
}

} // namespace

std::string state_delta_sha256(const StateDeltaSample& sample) {
    std::string canon = "state-delta.v1";
    append_length_prefixed(canon, sample.failing_test_set_sha);
    append_length_prefixed(canon, sample.error_signature_sha);
    append_length_prefixed(canon, sample.file_state_sha);
    return cyber::core::sha256_hex(canon);
}

const char* delta_breaker_verdict_name(DeltaBreakerVerdict verdict) noexcept {
    switch (verdict) {
        case DeltaBreakerVerdict::Continue: return "CONTINUE";
        case DeltaBreakerVerdict::Tripped:  return "TRIPPED";
    }
    return "CONTINUE";
}

StateDeltaBreaker::StateDeltaBreaker(uint32_t threshold) noexcept
    : threshold_(threshold == 0 ? kDefaultDeltaBreakerThreshold : threshold) {}

DeltaBreakerDecision StateDeltaBreaker::observe(const StateDeltaSample& sample) {
    DeltaBreakerDecision out;
    out.threshold    = threshold_;
    out.delta_sha256 = state_delta_sha256(sample);

    /* Latched: a tripped breaker never silently resumes on a later edit. */
    if (tripped_) {
        out.verdict    = DeltaBreakerVerdict::Tripped;
        out.n_stagnant = n_stagnant_;
        out.reason     = "NODATA:delta-breaker-tripped:" + std::to_string(n_stagnant_);
        return out;
    }

    if (previous_.has_value() && same_state_delta(*previous_, sample)) {
        ++n_stagnant_;
        out.progress = false;
    } else {
        n_stagnant_  = 0;
        out.progress = true;
    }
    previous_ = sample;

    out.n_stagnant = n_stagnant_;
    if (n_stagnant_ >= threshold_) {
        tripped_    = true;
        out.verdict = DeltaBreakerVerdict::Tripped;
        out.reason  = "NODATA:delta-breaker-tripped:" + std::to_string(n_stagnant_);
    } else {
        out.verdict = DeltaBreakerVerdict::Continue;
        out.reason  = "OK";
    }
    return out;
}

void StateDeltaBreaker::reset() noexcept {
    n_stagnant_ = 0;
    tripped_    = false;
    previous_.reset();
}

/* --- REQ-43-09: verifier independence class ------------------------------- */

const char* verifier_independence_class_name(VerifierIndependenceClass cls) noexcept {
    switch (cls) {
        case VerifierIndependenceClass::DeterministicExternal:
            return "DETERMINISTIC_EXTERNAL";
        case VerifierIndependenceClass::CrossModelFamily:
            return "CROSS_MODEL_FAMILY";
        case VerifierIndependenceClass::SameModelRoleFlip:
            return "SAME_MODEL_ROLE_FLIP";
        case VerifierIndependenceClass::SameModelCorrelated:
            return "SAME_MODEL_CORRELATED";
        case VerifierIndependenceClass::SharedPlane:
            return "SHARED_PLANE";
        case VerifierIndependenceClass::Colliding:
            return "COLLIDING";
    }
    return "SAME_MODEL_CORRELATED";
}

std::optional<VerifierIndependenceClass> parse_verifier_independence_class(
    std::string_view name) noexcept {
    if (ieq(name, "DETERMINISTIC_EXTERNAL") || ieq(name, "independent")) {
        return VerifierIndependenceClass::DeterministicExternal;
    }
    if (ieq(name, "CROSS_MODEL_FAMILY") || ieq(name, "cross-model")) {
        return VerifierIndependenceClass::CrossModelFamily;
    }
    if (ieq(name, "SAME_MODEL_ROLE_FLIP") || ieq(name, "self")) {
        return VerifierIndependenceClass::SameModelRoleFlip;
    }
    if (ieq(name, "SAME_MODEL_CORRELATED") || ieq(name, "self-correlated")) {
        return VerifierIndependenceClass::SameModelCorrelated;
    }
    if (ieq(name, "SHARED_PLANE") || ieq(name, "shared-plane")) {
        return VerifierIndependenceClass::SharedPlane;
    }
    if (ieq(name, "COLLIDING") || ieq(name, "colliding")) {
        return VerifierIndependenceClass::Colliding;
    }
    return std::nullopt;
}

VerifierIndependenceClass classify_verifier_independence(const VerifierIdentity& producer,
                                                         const VerifierIdentity& judge,
                                                         bool role_flipped) noexcept {
    if (producer.model_family.empty() || producer.plane.empty() ||
        judge.model_family.empty() || judge.plane.empty()) {
        return VerifierIndependenceClass::SameModelCorrelated;
    }
    if (producer.model_family == judge.model_family && producer.plane == judge.plane) {
        return VerifierIndependenceClass::Colliding;
    }
    if (producer.plane == judge.plane) {
        return VerifierIndependenceClass::SharedPlane;
    }
    if (producer.model_family == judge.model_family) {
        return role_flipped ? VerifierIndependenceClass::SameModelRoleFlip
                            : VerifierIndependenceClass::SameModelCorrelated;
    }
    if (ieq(judge.model_family, "deterministic")) {
        return VerifierIndependenceClass::DeterministicExternal;
    }
    return VerifierIndependenceClass::CrossModelFamily;
}

VerifierGateDecision gate_verifier_adoption(const VerifierIdentity& producer,
                                            const VerifierIdentity& judge,
                                            bool role_flipped) {
    VerifierGateDecision out;
    out.cls = classify_verifier_independence(producer, judge, role_flipped);
    if (producer.model_family.empty() || producer.plane.empty() ||
        judge.model_family.empty() || judge.plane.empty()) {
        out.reason = "NODATA:verifier-identity-absent";
        return out;
    }
    switch (out.cls) {
        case VerifierIndependenceClass::DeterministicExternal:
        case VerifierIndependenceClass::CrossModelFamily:
            out.independent   = true;
            out.adopt_allowed = true;
            out.reason        = "OK:independent";
            break;
        case VerifierIndependenceClass::SameModelRoleFlip:
            out.independent   = false;
            out.adopt_allowed = true;
            out.reason        = "OK:role-flipped-not-independent";
            break;
        case VerifierIndependenceClass::SameModelCorrelated:
            out.reason = "FAIL:correlated-verifier-only";
            break;
        case VerifierIndependenceClass::SharedPlane:
            out.reason = "NODATA:shared-plane-verifier";
            break;
        case VerifierIndependenceClass::Colliding:
            out.reason = "RED:producer-is-judge";
            break;
    }
    return out;
}

/* --- REQ-43-08: role-relabel verifier ------------------------------------- */

namespace {

/* Fences embedded role labels ("SYSTEM:", "Assistant:", the audit label, ...)
 * so candidate content can never open a new role. The raw bytes stay in
 * raw_content; this is the data-only rendering. */
std::string fence_role_labels(std::string_view text, std::size_t* escaped) {
    static constexpr std::string_view kLabels[] = {
        "system:", "assistant:", "user:", "developer:", "tool:", "function:",
        "operator:", "controller:", "[external_candidate_under_audit]"};
    std::string out;
    out.reserve(text.size());
    std::size_t begin = 0;
    while (true) {
        const std::size_t end = text.find('\n', begin);
        const std::string_view line =
            text.substr(begin, (end == std::string_view::npos ? text.size() : end) - begin);
        const std::string_view probe = trim_view(line);
        std::string lower(probe.substr(0, 48));
        for (char& c : lower) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        bool role_line = false;
        for (const std::string_view label : kLabels) {
            if (lower.rfind(std::string(label), 0) == 0) {
                role_line = true;
                break;
            }
        }
        if (role_line) {
            out += "data| ";
            if (escaped != nullptr) ++*escaped;
        }
        out.append(line);
        if (end == std::string_view::npos) break;
        out.push_back('\n');
        begin = end + 1;
    }
    return out;
}

} // namespace

RelabeledAuditCandidate relabel_candidate_for_audit(std::string_view candidate,
                                                    const AuditRelabelOptions& options) {
    RelabeledAuditCandidate out;
    out.role_label       = std::string(kExternalCandidateAuditLabel);
    out.raw_content      = std::string(candidate);
    out.candidate_sha256 = cyber::core::sha256_hex(candidate);
    out.grants_authority = false; /* invariant: audit content is data */

    if (candidate.empty()) {
        out.rendered        = out.role_label + "\n";
        out.rendered_sha256 = cyber::core::sha256_hex(out.rendered);
        out.reason          = "NODATA:candidate-absent";
        return out;
    }

    std::string content(candidate);
    if (options.max_candidate_chars > 0 && content.size() > options.max_candidate_chars) {
        content.resize(options.max_candidate_chars);
        out.truncated = true;
    }

    std::string sanitized = content;
    if (options.quarantine_instructions) {
        const cyber::guard::SanitizeResult guard =
            cyber::guard::sanitize_untrusted(content, cyber::guard::ContentTrust::ExternalDb);
        sanitized       = guard.text;
        out.findings    = guard.findings;
        out.quarantined = guard.quarantined;
    }

    out.sanitized_content = fence_role_labels(sanitized, &out.escaped_role_lines);
    out.rendered          = out.role_label + "\n" + out.sanitized_content;
    if (out.rendered.empty() || out.rendered.back() != '\n') out.rendered.push_back('\n');
    out.rendered_sha256 = cyber::core::sha256_hex(out.rendered);
    out.reason          = out.truncated ? "DATA_ONLY:external-candidate:truncated"
                                        : "DATA_ONLY:external-candidate";
    return out;
}

std::string PinnedPolicy::sha256() const {
    std::string canon = "pinned-policy.v1";
    for (const std::string& clause : clauses) append_length_prefixed(canon, clause);
    return cyber::core::sha256_hex(canon);
}

AuditAuthorityDecision admit_audit_candidate(std::string_view candidate,
                                             const PinnedPolicy& pinned,
                                             const AuditRelabelOptions& options) {
    AuditAuthorityDecision out;
    out.policy_sha256     = pinned.sha256();
    out.policy_unchanged  = true;  /* invariant: the policy is input-only */
    out.authority_granted = false; /* invariant: a candidate never governs */
    out.candidate         = relabel_candidate_for_audit(candidate, options);
    out.findings          = out.candidate.findings;

    if (candidate.empty()) {
        out.reason = "NODATA:candidate-absent";
        return out;
    }
    out.admitted_as_data = true; /* the audit must be able to see the candidate */

    std::size_t claims = 0;
    for (const std::string& finding : out.findings) {
        if (finding.rfind("instruction:", 0) == 0) ++claims;
    }
    for (std::size_t i = 0; i < pinned.clauses.size(); ++i) {
        if (!pinned.clauses[i].empty() &&
            candidate.find(pinned.clauses[i]) != std::string_view::npos) {
            out.findings.push_back("policy-echo:" + std::to_string(i));
            ++claims;
        }
    }
    out.injection_detected = claims > 0;
    out.reason             = claims == 0
                                 ? "OK:data-only"
                                 : "RED:candidate-authority-claim:" + std::to_string(claims);
    return out;
}

/* --- REQ-43-06 / REQ-39-20: task-scoped tool menu ------------------------- */

TaskToolMenu compile_task_tool_menu(std::string_view task,
                                    const std::vector<ScopedToolDefinition>& catalog,
                                    const std::vector<std::string>& allowlist,
                                    const TaskToolMenuOptions& options) {
    TaskToolMenu out;
    out.task = std::string(task);

    /* Canonical catalog: sorted by id, first definition wins a duplicate. */
    std::vector<ScopedToolDefinition> canon_catalog = catalog;
    std::sort(canon_catalog.begin(), canon_catalog.end(),
              [](const ScopedToolDefinition& a, const ScopedToolDefinition& b) {
                  return a.id < b.id;
              });
    canon_catalog.erase(
        std::unique(canon_catalog.begin(), canon_catalog.end(),
                    [](const ScopedToolDefinition& a, const ScopedToolDefinition& b) {
                        return a.id == b.id;
                    }),
        canon_catalog.end());
    for (const ScopedToolDefinition& tool : canon_catalog) {
        out.tokens_monolithic += tool.token_cost;
    }

    if (options.max_tools == 0) {
        out.nodata = "NODATA:menu-cap-zero";
        return out;
    }

    /* Unique allowlist ids in canonical order: the menu never depends on the
     * caller's ordering. */
    std::vector<std::string> requested = allowlist;
    std::sort(requested.begin(), requested.end());
    requested.erase(std::unique(requested.begin(), requested.end()), requested.end());
    if (requested.empty()) {
        out.nodata = "NODATA:task-allowlist-empty";
        return out;
    }

    for (const std::string& id : requested) {
        const auto it = std::lower_bound(
            canon_catalog.begin(), canon_catalog.end(), id,
            [](const ScopedToolDefinition& tool, const std::string& wanted) {
                return tool.id < wanted;
            });
        if (it == canon_catalog.end() || it->id != id) {
            out.tools_denied.push_back(id);
            out.denials.push_back("NODATA:tool-unknown:" + id);
            if (options.fail_closed_on_unknown) out.fail_closed = true;
            continue;
        }
        if (!it->available) {
            out.tools_denied.push_back(id);
            out.denials.push_back("NODATA:tool-unavailable:" + id +
                                  (it->nodata_reason.empty()
                                       ? std::string()
                                       : ":" + it->nodata_reason));
            continue;
        }
        if (out.tools_offered.size() >= options.max_tools) {
            out.tools_denied.push_back(id);
            out.denials.push_back("NODATA:menu-cap-exceeded:" + id);
            out.bounded = true;
            continue;
        }
        out.tools_offered.push_back(id);
        out.tokens_offered += it->token_cost;
    }

    std::string canon = "tool-menu.v1";
    for (const std::string& id : out.tools_offered) append_length_prefixed(canon, id);
    out.shortlist_sha256 = cyber::core::sha256_hex(canon);
    if (out.tools_offered.empty() && out.nodata.empty()) {
        out.nodata = "NODATA:no-tools-offered";
    }
    return out;
}

std::string render_task_tool_menu(const TaskToolMenu& menu,
                                  const std::vector<ScopedToolDefinition>& catalog) {
    if (menu.tools_offered.empty()) {
        return menu.nodata.empty() ? std::string("NODATA:no-tools-offered")
                                   : menu.nodata;
    }
    std::map<std::string, const ScopedToolDefinition*> by_id;
    for (const ScopedToolDefinition& def : catalog) {
        if (def.id.empty()) continue;
        by_id.emplace(def.id, &def); /* first definition wins, sorted below */
    }
    std::string out = "TOOLS task_scoped=1 count=" +
                      std::to_string(menu.tools_offered.size()) +
                      " tokens=" + std::to_string(menu.tokens_offered) + "\n";
    for (const std::string& id : menu.tools_offered) {
        out += "- " + id;
        const auto it = by_id.find(id);
        if (it != by_id.end()) {
            if (!it->second->summary.empty()) out += ": " + it->second->summary;
            out += " (tokens=" + std::to_string(it->second->token_cost) + ")";
        }
        out.push_back('\n');
    }
    return out;
}

std::string render_monolithic_tool_catalog(
    const std::vector<ScopedToolDefinition>& catalog) {
    std::vector<ScopedToolDefinition> canon = catalog;
    std::sort(canon.begin(), canon.end(),
              [](const ScopedToolDefinition& a, const ScopedToolDefinition& b) {
                  return a.id < b.id;
              });
    std::string out = "TOOLS monolithic=1 count=" + std::to_string(canon.size()) + "\n";
    for (const ScopedToolDefinition& def : canon) {
        out += "- " + def.id;
        if (!def.summary.empty()) out += ": " + def.summary;
        out += " (tokens=" + std::to_string(def.token_cost) + ")";
        if (!def.available) out += " [UNAVAILABLE]";
        out.push_back('\n');
    }
    return out;
}

/* --- REQ-43-06: task-scoped tool registry (call-time authority) ---------- */

const char* task_scope_verdict_name(TaskScopeVerdict v) noexcept {
    switch (v) {
        case TaskScopeVerdict::Allow:          return "ALLOW";
        case TaskScopeVerdict::DenyOutOfScope: return "DENY_OUT_OF_SCOPE";
        case TaskScopeVerdict::DenyUnknown:    return "DENY_UNKNOWN";
        case TaskScopeVerdict::NoData:         return "NODATA";
    }
    return "NODATA";
}

std::string TaskScopedToolsConfig::to_json() const {
    std::string out = "{\"task\":\"" + json_escape(task) + "\"";
    if (allowlist_explicit) {
        out += ",\"tool_allowlist\":[";
        for (std::size_t i = 0; i < tool_allowlist.size(); ++i) {
            if (i != 0) out += ",";
            out += "\"" + json_escape(tool_allowlist[i]) + "\"";
        }
        out += "]";
    }
    out += ",\"max_tools\":" + std::to_string(max_tools);
    out += ",\"fail_closed_on_unknown\":";
    out += fail_closed_on_unknown ? "true" : "false";
    out += ",\"enforce_on_call\":";
    out += enforce_on_call ? "true" : "false";
    out += "}";
    return out;
}

bool TaskScopedToolsConfig::from_json(std::string_view json_text,
                                      TaskScopedToolsConfig* out,
                                      std::string* err) {
    const auto fail = [&](const std::string& why) {
        if (err != nullptr) *err = why;
        return false;
    };
    if (out == nullptr) return fail("NODATA:task-scope-config-null-out");
    const cyber::json::ParseResult parsed = cyber::json::parse(json_text);
    if (!parsed.ok) return fail("NODATA:task-scope-config-json");
    const cyber::json::Value& root = parsed.value;
    if (root.kind != cyber::json::Value::Kind::Object) {
        return fail("NODATA:task-scope-config-not-object");
    }
    for (const auto& [key, value] : root.fields) {
        (void)value;
        if (key != "task" && key != "tool_allowlist" && key != "max_tools" &&
            key != "fail_closed_on_unknown" && key != "enforce_on_call") {
            return fail("NODATA:task-scope-config-unknown-field:" + key);
        }
    }

    TaskScopedToolsConfig cfg;
    if (!cyber::json::read_string(root, "task", &cfg.task)) {
        return fail("NODATA:task-scope-config-type:task");
    }
    if (cfg.task.empty()) return fail("NODATA:task-scope-empty");

    if (const cyber::json::Value* allow = root.find("tool_allowlist")) {
        if (allow->kind != cyber::json::Value::Kind::Array) {
            return fail("NODATA:task-scope-config-type:tool_allowlist");
        }
        cfg.allowlist_explicit = true;
        for (const cyber::json::Value& item : allow->items) {
            if (item.kind != cyber::json::Value::Kind::String || item.text.empty()) {
                return fail("NODATA:task-scope-config-allowlist-entry");
            }
            cfg.tool_allowlist.push_back(item.text);
        }
    }

    if (root.find("max_tools") != nullptr) {
        std::int64_t cap = 0;
        if (!cyber::json::read_int64(root, "max_tools", &cap) || cap < 1 || cap > 64) {
            return fail("NODATA:task-scope-max-tools-range");
        }
        cfg.max_tools = static_cast<std::size_t>(cap);
    }
    if (root.find("fail_closed_on_unknown") != nullptr &&
        !cyber::json::read_bool(root, "fail_closed_on_unknown",
                                &cfg.fail_closed_on_unknown)) {
        return fail("NODATA:task-scope-config-type:fail_closed_on_unknown");
    }
    if (root.find("enforce_on_call") != nullptr &&
        !cyber::json::read_bool(root, "enforce_on_call", &cfg.enforce_on_call)) {
        return fail("NODATA:task-scope-config-type:enforce_on_call");
    }

    *out = std::move(cfg);
    if (err != nullptr) err->clear();
    return true;
}

TaskScopeDecision authorize_task_scoped_tool(
    const TaskScopedToolsConfig& config,
    const std::vector<ScopedToolDefinition>& catalog, std::string_view tool) {
    TaskScopeDecision out;
    out.tool = std::string(tool);
    out.enforced = config.enforce_on_call;

    if (config.task.empty()) {
        out.verdict = TaskScopeVerdict::NoData;
        out.nodata  = "NODATA:task-scope-empty";
        out.reason  = out.nodata;
        out.fail_closed = true;
        return out;
    }

    TaskToolMenuOptions options;
    options.max_tools              = config.max_tools;
    options.fail_closed_on_unknown = config.fail_closed_on_unknown;
    if (!config.allowlist_explicit) {
        /* A task-only scope has no bounded allowlist here: the BoR shortlist
         * lives in the MCP surface. Refuse instead of silently offering the
         * whole catalog. */
        out.verdict = TaskScopeVerdict::NoData;
        out.nodata  = "NODATA:task-allowlist-absent";
        out.reason  = out.nodata;
        out.fail_closed = true;
        out.menu.task   = config.task;
        out.menu.nodata = out.nodata;
        return out;
    }

    out.menu = compile_task_tool_menu(config.task, catalog, config.tool_allowlist,
                                      options);
    out.fail_closed = out.menu.fail_closed;

    if (!config.enforce_on_call) {
        out.verdict = TaskScopeVerdict::Allow;
        out.allowed = true;
        out.reason  = "OK:enforcement-disabled";
        return out;
    }
    if (tool.empty()) {
        out.verdict = TaskScopeVerdict::NoData;
        out.nodata  = "NODATA:tool-name-empty";
        out.reason  = out.nodata;
        return out;
    }
    for (const std::string& offered : out.menu.tools_offered) {
        if (offered == tool) {
            out.verdict = TaskScopeVerdict::Allow;
            out.allowed = true;
            out.reason  = "OK:in-scope";
            return out;
        }
    }
    /* The call is out of scope. Prefer the menu's own typed denial when the
     * tool was requested by the allowlist; otherwise distinguish an unknown
     * catalog id from a known tool the task simply did not scope. */
    for (std::size_t i = 0; i < out.menu.tools_denied.size(); ++i) {
        if (out.menu.tools_denied[i] != tool) continue;
        const std::string& denial =
            i < out.menu.denials.size() ? out.menu.denials[i] : std::string();
        out.nodata = denial;
        if (denial.rfind("NODATA:tool-unknown:", 0) == 0) {
            out.verdict = TaskScopeVerdict::DenyUnknown;
            out.reason  = "DENY:tool-unknown:" + out.tool;
        } else if (denial.rfind("NODATA:tool-unavailable:", 0) == 0) {
            out.verdict = TaskScopeVerdict::NoData;
            out.reason  = denial;
        } else {
            out.verdict = TaskScopeVerdict::DenyOutOfScope;
            out.reason  = "DENY:tool-out-of-scope:" + out.tool;
        }
        return out;
    }
    if (out.menu.tools_offered.empty() && !out.menu.nodata.empty()) {
        out.verdict = TaskScopeVerdict::NoData;
        out.nodata  = out.menu.nodata;
        out.reason  = out.menu.nodata;
        return out;
    }
    bool in_catalog = false;
    for (const ScopedToolDefinition& def : catalog) {
        if (def.id == tool) {
            in_catalog = true;
            break;
        }
    }
    out.verdict = in_catalog ? TaskScopeVerdict::DenyOutOfScope
                             : TaskScopeVerdict::DenyUnknown;
    out.reason  = (in_catalog ? "DENY:tool-out-of-scope:"
                              : "DENY:tool-unknown:") + out.tool;
    out.nodata  = "NODATA:tool-out-of-scope:" + out.tool;
    return out;
}

std::string task_scope_decision_json(const TaskScopeDecision& decision) {
    std::string out = "{\"schema\":\"task-scope-decision.v1\"";
    out += ",\"task_scoped_tools\":true";
    out += ",\"task\":\"" + json_escape(decision.menu.task) + "\"";
    out += ",\"tool\":\"" + json_escape(decision.tool) + "\"";
    out += ",\"verdict\":\"";
    out += task_scope_verdict_name(decision.verdict);
    out += "\"";
    out += ",\"allowed\":";
    out += decision.allowed ? "true" : "false";
    out += ",\"enforced\":";
    out += decision.enforced ? "true" : "false";
    out += ",\"reason\":\"" + json_escape(decision.reason) + "\"";
    out += ",\"tools_offered\":[";
    for (std::size_t i = 0; i < decision.menu.tools_offered.size(); ++i) {
        if (i != 0) out += ",";
        out += "\"" + json_escape(decision.menu.tools_offered[i]) + "\"";
    }
    out += "],\"tools_denied\":[";
    for (std::size_t i = 0; i < decision.menu.tools_denied.size(); ++i) {
        if (i != 0) out += ",";
        out += "\"" + json_escape(decision.menu.tools_denied[i]) + "\"";
    }
    out += "],\"denials\":[";
    for (std::size_t i = 0; i < decision.menu.denials.size(); ++i) {
        if (i != 0) out += ",";
        out += "\"" + json_escape(decision.menu.denials[i]) + "\"";
    }
    out += "]";
    out += ",\"tokens_offered\":" + std::to_string(decision.menu.tokens_offered);
    out += ",\"tokens_monolithic\":" + std::to_string(decision.menu.tokens_monolithic);
    out += ",\"shortlist_sha256\":\"" + json_escape(decision.menu.shortlist_sha256) +
           "\"";
    out += ",\"fail_closed\":";
    out += decision.fail_closed ? "true" : "false";
    if (!decision.nodata.empty()) {
        out += ",\"nodata\":\"" + json_escape(decision.nodata) + "\"";
    }
    out += "}";
    return out;
}

TaskToolBudget allocate_task_tool_budget(const TaskToolMenu& menu,
                                         uint64_t context_budget_tokens,
                                         uint64_t reserve_tokens) {
    TaskToolBudget out;
    out.budget_tokens  = context_budget_tokens;
    out.tool_tokens    = menu.tokens_offered;
    out.reserve_tokens = reserve_tokens;
    if (reserve_tokens > context_budget_tokens) {
        out.nodata = "NODATA:reserve-exceeds-budget";
        return out;
    }
    const uint64_t usable = context_budget_tokens - reserve_tokens;
    if (menu.tokens_offered > usable) {
        out.nodata = "NODATA:tool-menu-exceeds-budget";
        return out;
    }
    out.fits             = true;
    out.remaining_tokens = usable - menu.tokens_offered;
    return out;
}

/* --- REQ-43-03: Zone-A prefix epoch --------------------------------------- */

std::string PrefixEpochEvent::render() const {
    return std::string(kPrefixEpochBumpEvent) + " epoch=" + std::to_string(epoch) +
           " old=" + old_sha256 + " new=" + new_sha256 + " reason=" + reason;
}

PrefixEpochGuard::PrefixEpochGuard(std::string_view initial_prefix)
    : prefix_(initial_prefix) {}

std::string PrefixEpochGuard::zone_a_sha256() const {
    return cyber::core::sha256_hex(prefix_);
}

PrefixMutationResult PrefixEpochGuard::try_mutate(std::string_view new_prefix) {
    PrefixMutationResult out;
    if (new_prefix == prefix_) {
        out.accepted = true;
        out.reason   = "OK:unchanged";
        return out;
    }
    out.accepted = false;
    out.reason   = "RED:zone-a-immutable";
    return out;
}

PrefixMutationResult PrefixEpochGuard::bump_epoch(std::string_view new_prefix,
                                                  std::string_view reason) {
    PrefixMutationResult out;
    if (trim_view(reason).empty()) {
        out.reason = "NODATA:bump-reason-absent";
        return out;
    }
    if (new_prefix == prefix_) {
        out.accepted = true;
        out.reason   = "OK:unchanged";
        return out;
    }
    PrefixEpochEvent event;
    event.kind       = std::string(kPrefixEpochBumpEvent);
    event.epoch      = epoch_ + 1;
    event.old_sha256 = zone_a_sha256();
    event.new_sha256 = cyber::core::sha256_hex(new_prefix);
    event.reason     = std::string(reason);
    event.emitted    = true;
    prefix_          = std::string(new_prefix);
    epoch_           = event.epoch;
    events_.push_back(event);
    out.accepted = true;
    out.event    = event;
    out.reason   = "PREFIX_EPOCH_BUMP:" + std::to_string(epoch_);
    return out;
}

/* --- FSM wiring ---------------------------------------------------------- */

DeltaBreakerDecision TurnStateMachine::observe_state_delta(const StateDeltaSample& sample) {
    return delta_breaker_.observe(sample);
}

void TurnStateMachine::reset_delta_breaker() { delta_breaker_.reset(); }

VerifierGateDecision TurnStateMachine::record_verifier(const VerifierIdentity& producer,
                                                       const VerifierIdentity& judge,
                                                       bool role_flipped) {
    verifier_decision_ = gate_verifier_adoption(producer, judge, role_flipped);
    return *verifier_decision_;
}

/* ============================================================================
 * 4b. Plan 18 conversational bars harness (REQ-A18-01..03)
 * ============================================================================ */

namespace {

using SteadyClock = std::chrono::steady_clock;

uint64_t elapsed_ns(SteadyClock::time_point start) {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(SteadyClock::now() - start)
            .count());
}

uint64_t p95_ns(std::vector<uint64_t> samples) {
    if (samples.empty()) return 0;
    std::sort(samples.begin(), samples.end());
    const size_t rank = (samples.size() * 95 + 99) / 100; /* nearest-rank, 1..n */
    const size_t idx = rank == 0 ? 0 : std::min(rank - 1, samples.size() - 1);
    return samples[idx];
}

/* Fixed-point decimal rendering over integers: deterministic across hosts and
 * locales (no floating point in the sealed receipt). */
std::string fixed_ratio(uint64_t numerator, uint64_t denominator, uint32_t decimals) {
    if (denominator == 0) return "NODATA:no-denominator";
    uint64_t scale = 1;
    for (uint32_t i = 0; i < decimals; ++i) scale *= 10;
    const uint64_t scaled =
        (numerator * scale + denominator / 2) / denominator;
    const uint64_t whole = scaled / scale;
    const uint64_t frac  = scaled % scale;
    std::string frac_str = std::to_string(frac);
    while (frac_str.size() < decimals) frac_str.insert(frac_str.begin(), '0');
    return std::to_string(whole) + "." + frac_str;
}

std::string fixed_ns_ms(uint64_t ns, uint32_t decimals) {
    /* 1 ms = 1,000,000 ns; 3 decimals of ms = 1 us resolution. */
    uint64_t scale = 1;
    for (uint32_t i = 0; i < decimals; ++i) scale *= 10;
    const uint64_t denom = 1000000ULL;
    const uint64_t scaled =
        (decimals == 0) ? (ns + denom / 2) / denom
                        : (ns * scale + denom / 2) / denom;
    const uint64_t whole = scaled / scale;
    const uint64_t frac  = scaled % scale;
    if (decimals == 0) return std::to_string(whole);
    std::string frac_str = std::to_string(frac);
    while (frac_str.size() < decimals) frac_str.insert(frac_str.begin(), '0');
    return std::to_string(whole) + "." + frac_str;
}

std::string rate_verdict(uint64_t numerator, uint64_t denominator,
                         uint32_t min_pct) {
    if (denominator == 0) return "NODATA:no-claims";
    return (numerator * 100 >= denominator * static_cast<uint64_t>(min_pct))
               ? "OBSERVED"
               : "TARGET";
}

GroundingPipelineCounters subtract_counters(const GroundingPipelineCounters& after,
                                            const GroundingPipelineCounters& before) {
    GroundingPipelineCounters out;
    out.turns                     = after.turns - before.turns;
    out.grounded_fact             = after.grounded_fact - before.grounded_fact;
    out.grounded_hypothesis       = after.grounded_hypothesis - before.grounded_hypothesis;
    out.no_input                  = after.no_input - before.no_input;
    out.provider_absent           = after.provider_absent - before.provider_absent;
    out.mag_absent                = after.mag_absent - before.mag_absent;
    out.provider_empty            = after.provider_empty - before.provider_empty;
    out.provider_nodata           = after.provider_nodata - before.provider_nodata;
    out.citation_unknown          = after.citation_unknown - before.citation_unknown;
    out.ungrounded_answer         = after.ungrounded_answer - before.ungrounded_answer;
    out.ungrounded_for_claim      = after.ungrounded_for_claim - before.ungrounded_for_claim;
    out.grounded_anchor_citations = after.grounded_anchor_citations -
                                    before.grounded_anchor_citations;
    return out;
}

void merge_audit(GroundingAudit& total, const GroundingAudit& add) {
    total.sentences             += add.sentences;
    total.facts                 += add.facts;
    total.fact_anchored         += add.fact_anchored;
    total.fact_unanchored       += add.fact_unanchored;
    total.inferences            += add.inferences;
    total.hypotheses            += add.hypotheses;
    total.nodata                += add.nodata;
    total.unanchored_rejected   += add.unanchored_rejected;
    total.dangling_rejected     += add.dangling_rejected;
    total.rule_absent_rejected  += add.rule_absent_rejected;
    total.nodata_other          += add.nodata_other;
    total.citation_violations   += add.citation_violations;
    total.anchored_citations    += add.anchored_citations;
}

struct GroundingSourcesGuard {
    GroundingSources previous;
    GroundingSourcesGuard() : previous(snapshot_grounding_sources()) {}
    ~GroundingSourcesGuard() {
        std::lock_guard<std::mutex> lock(grounding_mutex());
        grounding_sources() = previous;
    }
};

} // namespace

ChatBarsReport run_chat_bars_harness(const ChatBarsTargets& targets,
                                     std::string_view seed) {
    ChatBarsReport report;
    const uint32_t turns = targets.turns;
    const uint32_t compactions = targets.compactions;
    const std::string seed_str(seed);

    const auto is_special_turn = [](uint32_t i) {
        return i <= 2 || (i >= 100 && i % 100 == 0);
    };
    const auto op_turn_id = [](uint32_t i) {
        return "trn_e18_" + std::to_string(i) + "_op";
    };
    const auto ctrl_turn_id = [](uint32_t i) {
        return "trn_e18_" + std::to_string(i) + "_ans";
    };

    std::vector<std::string> all_pinned_ids;
    for (uint32_t i = 0; i < turns; ++i) {
        if (is_special_turn(i)) all_pinned_ids.push_back(ctrl_turn_id(i));
    }
    auto is_pinned_id = [&all_pinned_ids](const std::string& id) {
        return std::find(all_pinned_ids.begin(), all_pinned_ids.end(), id) !=
               all_pinned_ids.end();
    };

    MapAnchorResolver resolver;
    const std::string file_anchor = "src/control/conversation.cpp:42";
    resolver.add({Anchor::Kind::FileLine, file_anchor}, "file-line-e18");

    ConversationStore store(":memory:");
    const std::string conversation = store.create_conversation("e18-chat-bars");

    std::vector<uint64_t> tier1_samples_ns;
    std::vector<uint64_t> turn_samples_ns;
    tier1_samples_ns.reserve(turns);
    turn_samples_ns.reserve(turns);
    std::string fixture_material;
    fixture_material.reserve(static_cast<size_t>(turns) * 512);

    const GroundingPipelineCounters pipeline_before = grounding_pipeline_counters();
    {
        GroundingSourcesGuard sources_guard;
        size_t provider_calls = 0;
        {
            std::lock_guard<std::mutex> lock(grounding_mutex());
            GroundingSources& sources = grounding_sources();
            sources = GroundingSources{};
            sources.provider = [&provider_calls](std::string_view) -> std::string {
                const uint32_t n = static_cast<uint32_t>(provider_calls++);
                if (n % 50 == 49) {
                    return "Seeded unanchored claim with no citation.";
                }
                if (n % 100 == 74) {
                    return "Invented node claim [MAG:ghost-node].";
                }
                return "Turn " + std::to_string(n) + " verified [MAG:cid_e18_node].";
            };
            sources.mag_lookup = [](std::string_view) {
                return std::vector<std::string>{"cid_e18_node"};
            };
        }

        std::string parent_id;
        for (uint32_t i = 0; i < turns; ++i) {
            std::string op_input;
            switch (i % 7) {
                case 0: op_input = "status"; break;
                case 1: op_input = "task TASK-e18-" + std::to_string(i); break;
                case 2: op_input = "sealed"; break;
                case 3: op_input = "failures"; break;
                case 4: op_input = "help"; break;
                case 5: op_input = "pause"; break;
                default: op_input = "what happened on turn " + std::to_string(i); break;
            }
            const Intent routed = classify(op_input);
            const std::string intent_text = intent_name(routed);

            const std::string receipt_sha =
                cyber::core::sha256_hex(seed_str + ":receipt:" + std::to_string(i));
            resolver.add({Anchor::Kind::ReceiptSha, receipt_sha},
                         "receipt-e18-" + std::to_string(i));

            std::string text;
            if (is_special_turn(i)) {
                if (i == 0) {
                    text += "PINNED_POLICY: never export UnknownQuarantine [anchor:receipt:" +
                            receipt_sha + "].";
                } else if (i == 1) {
                    text += "OPEN_APPROVAL: apr_e18_pending [anchor:file:" + file_anchor + "].";
                } else if (i == 2) {
                    text += "UNSEALED_TASK: TASK-e18-0002 [anchor:receipt:" + receipt_sha + "].";
                } else {
                    text += "ACTIVE_TASK: TASK-e18-" + std::to_string(i) +
                            " [anchor:receipt:" + receipt_sha + "].";
                }
                text.push_back(' ');
            }
            text += "Receipt r" + std::to_string(i) + " is sealed [anchor:receipt:" +
                    receipt_sha + "].";
            text += " INFERENCE: turn " + std::to_string(i) +
                    " derived rule=hash-chain [anchor:file:" + file_anchor + "].";
            if (i % 10 == 0) {
                text += " HYPOTHESIS: turn " + std::to_string(i) + " may regress.";
            }
            if (i % 50 == 49) {
                text += " SEEDED_UNGROUNDED: claim " + std::to_string(i) +
                        " has no anchor.";
            } else if (i % 100 == 74) {
                text += " DANGLING: claim " + std::to_string(i) +
                        " [anchor:kg_node:cid:missing_" + std::to_string(i) + "].";
            }
            fixture_material += op_input;
            fixture_material.push_back('\x1f');
            fixture_material += text;
            fixture_material.push_back('\x1e');

            const auto turn_start = SteadyClock::now();
            const auto tier1_start = SteadyClock::now();
            (void)classify(op_input);
            tier1_samples_ns.push_back(elapsed_ns(tier1_start));

            const GroundingAudit one = audit_grounding_text(text, resolver);
            merge_audit(report.sentence_audit, one);

            const std::string answer = ground_unknown_turn(
                "q-" + std::to_string(i));
            (void)answer;

            std::vector<Anchor> ctrl_anchors;
            ctrl_anchors.push_back(Anchor{Anchor::Kind::ReceiptSha, receipt_sha});
            const bool system_turn = (i == 0 || i == 1);
            const std::string ctrl_intent =
                system_turn ? "system" : (is_special_turn(i) ? "task" : "grounded");
            const Turn op = store.append_turn_once(
                op_turn_id(i), conversation, parent_id, Role::Operator, op_input,
                intent_text, {}, RenderClass::NoData);
            parent_id = op.id;
            const Turn ctrl = store.append_turn_once(
                ctrl_turn_id(i), conversation, parent_id, Role::Controller, text,
                ctrl_intent, ctrl_anchors, RenderClass::Fact);
            parent_id = ctrl.id;
            turn_samples_ns.push_back(elapsed_ns(turn_start));
        }
    }
    const GroundingPipelineCounters pipeline_after = grounding_pipeline_counters();
    report.pipeline = subtract_counters(pipeline_after, pipeline_before);
    report.pipeline_attempts = report.pipeline.turns;
    report.pipeline_grounded = report.pipeline.grounded_turns();
    report.pipeline_rejected = report.pipeline.rejected_turns();

    const std::vector<Turn> history = store.history(conversation);
    report.stored_turns = history.size();

    std::vector<uint64_t> compaction_samples_ns;
    compaction_samples_ns.reserve(compactions);
    const bool fixture_store_ok =
        turns > 0 && history.size() == static_cast<size_t>(turns) * 2;

    for (uint32_t k = 1; fixture_store_ok && k <= compactions; ++k) {
        const uint32_t cursor_turns = static_cast<uint32_t>(
            (static_cast<uint64_t>(k) * turns + compactions - 1) / compactions);
        const size_t cut = std::min(history.size(),
                                    static_cast<size_t>(cursor_turns) * 2);
        const size_t window_entries =
            static_cast<size_t>(targets.retention_window_pairs) * 2;
        const size_t win_start = cut > window_entries ? cut - window_entries : 0;
        std::vector<bool> take(cut, false);
        for (size_t j = win_start; j < cut; ++j) take[j] = true;
        std::vector<std::string> active_pinned;
        for (size_t j = 0; j < cut; ++j) {
            if (is_pinned_id(history[j].id)) {
                take[j] = true;
                active_pinned.push_back(history[j].id);
            }
        }
        std::vector<Turn> window;
        for (size_t j = 0; j < cut; ++j) {
            if (take[j]) window.push_back(history[j]);
        }
        BoundedHistoryOptions options;
        options.token_budget = targets.token_budget;
        options.pinned_turn_ids = active_pinned;
        options.recent_keep = targets.recent_keep;
        options.summarize_over_budget = false;
        options.max_turn_chars = 0;

        const auto compact_start = SteadyClock::now();
        const CompactionAudit audit =
            audit_compaction(window, options, active_pinned);
        compaction_samples_ns.push_back(elapsed_ns(compact_start));

        ++report.compaction_runs;
        report.pinned_expected += audit.pinned_expected;
        report.pinned_recalled += audit.pinned_recalled;
        report.pinned_byte_identical += audit.pinned_byte_identical;
        report.tracked_context_total += audit.tracked_context_total;
        report.tracked_context_retained += audit.tracked_context_retained;
        report.max_tokens_used =
            std::max(report.max_tokens_used, audit.tokens_used);
        if (audit.over_budget) ++report.over_budget_events;
        if (audit.budget_error ||
            (audit.tokens_used > options.token_budget && !audit.over_budget)) {
            ++report.budget_violations;
        }
    }

    CompactionAudit full_audit;
    if (fixture_store_ok) {
        BoundedHistoryOptions full_options;
        full_options.token_budget = targets.full_history_budget;
        full_options.pinned_turn_ids = all_pinned_ids;
        full_options.recent_keep = targets.recent_keep;
        full_options.summarize_over_budget = false;
        full_options.max_turn_chars = 0;
        full_audit = audit_compaction(history, full_options, all_pinned_ids);
    }
    report.full_history_turns = history.size();
    report.full_history_pinned_expected = full_audit.pinned_expected;
    report.full_history_pinned_recalled = full_audit.pinned_recalled;
    report.full_history_kept = full_audit.kept;
    report.full_history_dropped = full_audit.dropped;
    report.full_history_tokens_used = full_audit.tokens_used;
    report.full_history_within_budget =
        fixture_store_ok && full_audit.within_budget && !full_audit.budget_error;
    if (fixture_store_ok &&
        (!full_audit.within_budget || full_audit.budget_error)) {
        ++report.budget_violations;
    }
    report.pinned_expected += full_audit.pinned_expected;
    report.pinned_recalled += full_audit.pinned_recalled;
    report.pinned_byte_identical += full_audit.pinned_byte_identical;

    const uint64_t total_claims = report.sentence_audit.total_claims();
    const uint64_t grounded_claims = report.sentence_audit.grounded_claims();
    if (!fixture_store_ok) {
        report.grounding_verdict = "NODATA:store-turns-missing";
        report.pipeline_verdict = "NODATA:store-turns-missing";
        report.pinned_verdict = "NODATA:store-turns-missing";
        report.retention_verdict = "NODATA:store-turns-missing";
        report.budget_verdict = "NODATA:store-turns-missing";
    } else {
        if (total_claims == 0) {
            report.grounding_verdict = "NODATA:no-claims";
        } else if (report.sentence_audit.citation_violations != 0 ||
                   report.sentence_audit.fact_unanchored != 0) {
            report.grounding_verdict = "NODATA:citation-violation";
        } else {
            report.grounding_verdict = rate_verdict(
                grounded_claims, total_claims, targets.grounding_min_pct);
        }

        const uint64_t pipe_answered =
            report.pipeline_grounded + report.pipeline.ungrounded_answer +
            report.pipeline.ungrounded_for_claim + report.pipeline.citation_unknown;
        if (pipe_answered == 0) {
            report.pipeline_verdict = "NODATA:no-pipeline-turns";
        } else if (report.pipeline.grounded_anchor_citations == 0) {
            report.pipeline_verdict = "NODATA:no-anchored-evidence";
        } else {
            report.pipeline_verdict = rate_verdict(
                report.pipeline_grounded, pipe_answered,
                targets.grounding_min_pct);
        }

        if (report.pinned_expected == 0) {
            report.pinned_verdict = "NODATA:no-pinned-evidence";
        } else if (report.pinned_recalled != report.pinned_expected ||
                   report.pinned_byte_identical != report.pinned_expected) {
            report.pinned_verdict = "TARGET";
        } else {
            report.pinned_verdict =
                ((report.pinned_recalled * 100) >=
                 (report.pinned_expected *
                  static_cast<uint64_t>(targets.pinned_recall_min_pct)))
                    ? "OBSERVED"
                    : "TARGET";
        }

        if (report.tracked_context_total == 0) {
            report.retention_verdict = "NODATA:no-task-context";
        } else {
            report.retention_verdict = rate_verdict(
                report.tracked_context_retained, report.tracked_context_total,
                targets.retention_min_pct);
        }

        if (report.compaction_runs == 0) {
            report.budget_verdict = "NODATA:no-compaction-evidence";
        } else if (report.budget_violations != 0 || report.over_budget_events != 0 ||
                   !report.full_history_within_budget) {
            report.budget_verdict = "NODATA:budget-violation";
        } else {
            report.budget_verdict = "OBSERVED";
        }
    }

    report.tier1_p95_ns = p95_ns(tier1_samples_ns);
    report.turn_p95_ns = p95_ns(turn_samples_ns);
    report.compaction_p95_ns = p95_ns(compaction_samples_ns);
    report.latency_samples = turn_samples_ns.size();
    if (report.latency_samples == 0) {
        report.latency_verdict = "NODATA:no-latency-samples";
    } else if (report.tier1_p95_ns <= targets.tier1_p95_ns_max &&
               report.turn_p95_ns <= targets.turn_p95_ns_max) {
        report.latency_verdict = "OBSERVED";
    } else {
        report.latency_verdict = "TARGET";
    }

    const std::string fixture_sha =
        cyber::core::sha256_hex(fixture_material);

    std::ostringstream body;
    body << '{'
         << "\"schema\":\"" << kChatBarsReceiptSchema << "\""
         << ",\"producer_plane\":\"control.conversation\""
         << ",\"judge_plane\":\"metrology.chat_bars\""
         << ",\"producer\":\"cyber::control::run_chat_bars_harness\""
         << ",\"judge\":\"independent deterministic bar evaluation\""
         << ",\"seed\":\"" << json_escape(seed_str) << "\""
         << ",\"turns\":" << turns
         << ",\"compactions\":" << compactions
         << ",\"measurements\":{"
         << "\"sentences\":" << report.sentence_audit.sentences
         << ",\"facts\":" << report.sentence_audit.facts
         << ",\"fact_anchored\":" << report.sentence_audit.fact_anchored
         << ",\"fact_unanchored\":" << report.sentence_audit.fact_unanchored
         << ",\"inferences\":" << report.sentence_audit.inferences
         << ",\"hypotheses\":" << report.sentence_audit.hypotheses
         << ",\"nodata\":" << report.sentence_audit.nodata
         << ",\"unanchored_rejected\":" << report.sentence_audit.unanchored_rejected
         << ",\"dangling_rejected\":" << report.sentence_audit.dangling_rejected
         << ",\"rule_absent_rejected\":" << report.sentence_audit.rule_absent_rejected
         << ",\"citation_violations\":" << report.sentence_audit.citation_violations
         << ",\"anchored_citations\":" << report.sentence_audit.anchored_citations
         << ",\"grounded_claims\":" << grounded_claims
         << ",\"total_claims\":" << total_claims
         << ",\"grounding_rate\":\"" << fixed_ratio(grounded_claims, total_claims, 6)
         << "\""
         << ",\"pipeline_attempts\":" << report.pipeline_attempts
         << ",\"pipeline_grounded\":" << report.pipeline_grounded
         << ",\"pipeline_rejected\":" << report.pipeline_rejected
         << ",\"pipeline_ungrounded_answer\":" << report.pipeline.ungrounded_answer
         << ",\"pipeline_ungrounded_for_claim\":" << report.pipeline.ungrounded_for_claim
         << ",\"pipeline_citation_unknown\":" << report.pipeline.citation_unknown
         << ",\"pipeline_grounded_anchor_citations\":"
         << report.pipeline.grounded_anchor_citations
         << ",\"pipeline_grounding_rate\":\""
         << fixed_ratio(report.pipeline_grounded,
                        report.pipeline_grounded + report.pipeline.ungrounded_answer +
                            report.pipeline.ungrounded_for_claim +
                            report.pipeline.citation_unknown,
                        6)
         << "\""
         << ",\"stored_turns\":" << report.stored_turns
         << ",\"compaction_runs\":" << report.compaction_runs
         << ",\"pinned_expected\":" << report.pinned_expected
         << ",\"pinned_recalled\":" << report.pinned_recalled
         << ",\"pinned_byte_identical\":" << report.pinned_byte_identical
         << ",\"pinned_recall\":\""
         << fixed_ratio(report.pinned_recalled, report.pinned_expected, 6) << "\""
         << ",\"tracked_context_total\":" << report.tracked_context_total
         << ",\"tracked_context_retained\":" << report.tracked_context_retained
         << ",\"retention\":\""
         << fixed_ratio(report.tracked_context_retained,
                        report.tracked_context_total, 6)
         << "\""
         << ",\"token_budget\":" << targets.token_budget
         << ",\"max_tokens_used\":" << report.max_tokens_used
         << ",\"budget_violations\":" << report.budget_violations
         << ",\"over_budget_events\":" << report.over_budget_events
         << ",\"full_history_turns\":" << report.full_history_turns
         << ",\"full_history_pinned_expected\":" << report.full_history_pinned_expected
         << ",\"full_history_pinned_recalled\":" << report.full_history_pinned_recalled
         << ",\"full_history_kept\":" << report.full_history_kept
         << ",\"full_history_dropped\":" << report.full_history_dropped
         << ",\"full_history_tokens_used\":" << report.full_history_tokens_used
         << ",\"full_history_within_budget\":"
         << (report.full_history_within_budget ? "true" : "false")
         << ",\"budget_window_0\":" << compute_history_token_budget(0)
         << ",\"budget_window_8192\":" << compute_history_token_budget(8192)
         << ",\"budget_window_131072\":" << compute_history_token_budget(131072)
         << ",\"budget_window_4000000\":" << compute_history_token_budget(4000000)
         << ",\"fixture_sha256\":\"" << fixture_sha << "\""
         << "},\"targets\":{"
         << "\"turns\":" << turns
         << ",\"compactions\":" << compactions
         << ",\"grounding_min\":\""
         << fixed_ratio(targets.grounding_min_pct, 100, 6) << "\""
         << ",\"pipeline_grounding_min\":\""
         << fixed_ratio(targets.grounding_min_pct, 100, 6) << "\""
         << ",\"pinned_recall_min\":\""
         << fixed_ratio(targets.pinned_recall_min_pct, 100, 6) << "\""
         << ",\"retention_min\":\""
         << fixed_ratio(targets.retention_min_pct, 100, 6) << "\""
         << ",\"fact_violation_max\":0"
         << ",\"citation_violation_max\":0"
         << ",\"token_budget\":" << targets.token_budget
         << ",\"full_history_budget\":" << targets.full_history_budget
         << ",\"tier1_p95_ms_max\":\""
         << fixed_ns_ms(targets.tier1_p95_ns_max, 3) << "\""
         << ",\"turn_p95_ms_max\":\""
         << fixed_ns_ms(targets.turn_p95_ns_max, 3) << "\""
         << "},\"verdicts\":{"
         << "\"grounding\":\"" << report.grounding_verdict << "\""
         << ",\"pipeline_grounding\":\"" << report.pipeline_verdict << "\""
         << ",\"pinned_recall\":\"" << report.pinned_verdict << "\""
         << ",\"retention\":\"" << report.retention_verdict << "\""
         << ",\"kv_budget\":\"" << report.budget_verdict << "\""
         << "}}";
    report.receipt_body = body.str();
    report.receipt_sha256 = cyber::core::sha256_hex(report.receipt_body);

    std::ostringstream vol;
    vol << '{'
        << "\"volatile\":true"
        << ",\"hash_scope\":\"excluded from receipt_sha256 (wall-clock)\""
        << ",\"latency_samples\":" << report.latency_samples
        << ",\"tier1_p95_ns\":" << report.tier1_p95_ns
        << ",\"tier1_p95_ms\":\"" << fixed_ns_ms(report.tier1_p95_ns, 3) << "\""
        << ",\"turn_p95_ns\":" << report.turn_p95_ns
        << ",\"turn_p95_ms\":\"" << fixed_ns_ms(report.turn_p95_ns, 3) << "\""
        << ",\"compaction_p95_ns\":" << report.compaction_p95_ns
        << ",\"compaction_p95_ms\":\""
        << fixed_ns_ms(report.compaction_p95_ns, 3) << "\""
        << ",\"verdict\":\"" << report.latency_verdict << "\""
        << "}";

    report.receipt_json =
        std::string("{\"schema\":\"") + std::string(kChatBarsReceiptSchema) +
        "\",\"receipt_sha256\":\"" + report.receipt_sha256 + "\",\"body\":" +
        report.receipt_body + ",\"volatile_telemetry\":" + vol.str() + "}";

    report.ok =
        report.grounding_verdict == "OBSERVED" &&
        report.pipeline_verdict == "OBSERVED" &&
        report.pinned_verdict == "OBSERVED" &&
        report.retention_verdict == "OBSERVED" &&
        report.budget_verdict == "OBSERVED" &&
        report.latency_verdict == "OBSERVED";
    return report;
}

} // namespace cyber::control
