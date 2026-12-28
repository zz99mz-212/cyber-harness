#include "cyber/adaptive_granularity.hpp"
#include "cyber/agent_db_ingest.hpp"
#include "cyber/assurance.hpp"
#include "cyber/ast_patch_crdt.hpp"
#include "cyber/capability.hpp"
#include "cyber/concept_miner.hpp"
#include "cyber/symbol_resolver.hpp"
#include "cyber/cellular_sheaf.hpp"
#include "cyber/context_manager.hpp"
#include "cyber/control.hpp"
#include "cyber/conversation.hpp"
#include "cyber/core.hpp"
#include "cyber/fleet.hpp"
#include "cyber/fleet_supervisor.hpp"
#include "cyber/fortress.hpp"
#include "cyber/frontier_arena.hpp"
#include "cyber/frontier_planner.hpp"
#include "cyber/frontier_tempering.hpp"
#include "cyber/harness_abi.h"
#include "cyber/homeostatic_governor.hpp"
#include "cyber/ideation_proposer.hpp"
#include "cyber/immune_system.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/live_kg.hpp"
#include "cyber/mcp_federation.hpp"
#include "cyber/tls_transport.hpp"
#include "cyber/mcp_transport.hpp"
#include "cyber/model_iso_profile.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/metrology.hpp"
#include "cyber/receipt_v3.hpp"
#include "cyber/plan_audit.hpp"
#include "cyber/operator_inbox.hpp"
#include "cyber/project_adapter.hpp"
#include "cyber/project_context.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/provider_transport.hpp"
#include "cyber/rdf.hpp"
#include "cyber/research_phase.hpp"
#include "cyber/resources.hpp"
#include "cyber/sandbox.hpp"
#include "cyber/shadow_mirror.hpp"
#include "cyber/sovereign_attest.hpp"
#include "cyber/sparql.hpp"
#include "cyber/storage.hpp"
#include "cyber/upgrade.hpp"
#include "cyber/workspace_index.hpp"
#include "cyber/bridge_certify.hpp"
#include "cyber/clause_repair.hpp"
#include "cyber/conformal_q32.hpp"
#include "cyber/coverage_stop.hpp"
#include "cyber/embedding_bridge.hpp"
#include "cyber/energy_verifier.hpp"
#include "cyber/experiment_receipt.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/frontier_dm_vne.hpp"
#include "cyber/frontier_lorentz_index.hpp"
#include "cyber/frontier_sb_qubo.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/git_harness_dag.hpp"
#include "cyber/llama_bridge.hpp"
#include "cyber/model_router.hpp"
#include "cyber/model_tuning.hpp"
#include "cyber/physics_latent/syntergic_field.hpp"
#include "cyber/reason/discovery_engines.hpp"
#include "cyber/reason/reasoning_engine.hpp"
#include "cyber/reason/relation_vocab.hpp"
#include "cyber/recursive_engine.hpp"
#include "cyber/specialist_bridge.hpp"
#include "cyber/uscwm_store.hpp"
#include "cyber/workflow_engine.hpp"
/* Last on purpose: the U08 policy header pulls in <regex>, and the KG headers
 * carry a compile-time poison check (CW_REGEX_IN_KG) that must see a
 * regex-free environment. The guard is policy-only and needs no KG types. */
#include "cyber/instruction_guard.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <concepts>
#include <condition_variable>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

/*
 * Native C++23 JSON-RPC 2.0 MCP server (cyber-mcp).
 * Exposes the canonical harness_* tools backed by live KG, Tesseract, HPC Audit,
 * Minimax GAN, Fortress, GAN-72, GSN, and LM Studio. The count is never stated
 * here: the canonical table in src/core/capability.cpp is the single source.
 *
 * Transports: stdio (default), AF_UNIX stream socket (`uds`), and HTTP/1.1
 * POST (`http`). Every transport shares one validating JSON-RPC parser and one
 * receipt chain; TLS is refused typed rather than downgraded.
 *
 * R34-02: the tool name set lives in exactly one place, the canonical table in
 * src/core/capability.cpp. Advertisement (tools/list), classification
 * (mcp_tool_status) and dispatch coverage all derive from it.
 */
namespace cyber::capability {
/* Defined in src/core/capability.cpp alongside the canonical table. Declared
 * here because the capability header predates the description accessor. */
const char* mcp_tool_description(std::string_view name);
} // namespace cyber::capability

namespace cyber::rdf {
/* Defined in src/kg/sparql.cpp. Declared here (rather than in sparql.hpp) so
 * the MCP surface can reuse the SPARQL engine's row cap and Turtle rendering
 * without forking a second result model. */
void cap_sparql_rows(SparqlResult& result, std::size_t limit, bool& truncated);
std::string sparql_rows_to_turtle(const SparqlResult& result);
} // namespace cyber::rdf

namespace {

enum class ToolOutcome { IMPLEMENTED, NODATA, UNKNOWN };

struct ToolDispatchResult {
    ToolOutcome outcome;
    int         error_code;
    std::string message;
};

std::string json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (const char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

bool is_advertised_tool(std::string_view name) {
    for (const auto& tool : cyber::capability::mcp_tool_status()) {
        if (name == tool.name) return true;
    }
    return false;
}

ToolDispatchResult dispatch_tool(std::string_view name) {
    if (!is_advertised_tool(name)) {
        return {ToolOutcome::UNKNOWN, -32601, "Tool not found: " + json_escape(name)};
    }
    for (const auto& tool : cyber::capability::mcp_tool_status()) {
        if (name != tool.name) continue;
        if (tool.implemented) return {ToolOutcome::IMPLEMENTED, 0, {}};
        const std::string reason =
            tool.nodata_reason.empty() ? std::string("tool-not-implemented") : tool.nodata_reason;
        return {ToolOutcome::NODATA, -32001, "NODATA:" + reason};
    }
    return {ToolOutcome::NODATA, -32001, "NODATA:tool-not-implemented"};
}

/* =========================================================================
 * PLAN/CONTROL tool execution: signed-command validation (harness ABI) and
 * durable WAL ledger writes. An unsigned call is refused before any write.
 * ========================================================================= */

struct JsonArgs {
    std::map<std::string, std::string> strings;
    std::map<std::string, std::string> raw;
    std::map<std::string, double>      numbers;

    bool has(std::string_view key) const { return raw.find(std::string(key)) != raw.end(); }
    bool has_number(std::string_view key) const { return numbers.find(std::string(key)) != numbers.end(); }

    std::string get(std::string_view key, std::string def = {}) const {
        auto it = strings.find(std::string(key));
        return it == strings.end() ? std::move(def) : it->second;
    }
    double get_number(std::string_view key, double def = 0.0) const {
        auto it = numbers.find(std::string(key));
        return it == numbers.end() ? def : it->second;
    }
};

void skip_ws(std::string_view s, size_t& i) {
    while (i < s.size()) {
        const char c = s[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            ++i;
        } else {
            break;
        }
    }
}

bool parse_json_string_at(std::string_view s, size_t& i, std::string& out) {
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    out.clear();
    while (i < s.size()) {
        const char c = s[i++];
        if (c == '"') return true;
        if (c != '\\') {
            out.push_back(c);
            continue;
        }
        if (i >= s.size()) return false;
        const char esc = s[i++];
        switch (esc) {
            case '"':  out.push_back('"');  break;
            case '\\': out.push_back('\\'); break;
            case '/':  out.push_back('/');  break;
            case 'b':  out.push_back('\b'); break;
            case 'f':  out.push_back('\f'); break;
            case 'n':  out.push_back('\n'); break;
            case 'r':  out.push_back('\r'); break;
            case 't':  out.push_back('\t'); break;
            case 'u': {
                if (i + 4 > s.size()) return false;
                for (int k = 0; k < 4; ++k) {
                    if (!std::isxdigit(static_cast<unsigned char>(s[i + static_cast<size_t>(k)]))) {
                        return false;
                    }
                }
                i += 4;
                out.push_back('?'); /* non-ASCII escapes are not used by the tool surface */
                break;
            }
            default: return false;
        }
    }
    return false;
}

bool skip_json_value(std::string_view s, size_t& i) {
    skip_ws(s, i);
    if (i >= s.size()) return false;
    const char c = s[i];
    if (c == '"') {
        std::string ignored;
        return parse_json_string_at(s, i, ignored);
    }
    if (c == '{' || c == '[') {
        const char open = c;
        const char close = (c == '{') ? '}' : ']';
        ++i;
        skip_ws(s, i);
        if (i < s.size() && s[i] == close) {
            ++i;
            return true;
        }
        while (i < s.size()) {
            if (open == '{') {
                skip_ws(s, i);
                std::string key;
                if (!parse_json_string_at(s, i, key)) return false;
                skip_ws(s, i);
                if (i >= s.size() || s[i] != ':') return false;
                ++i;
            }
            if (!skip_json_value(s, i)) return false;
            skip_ws(s, i);
            if (i < s.size() && s[i] == ',') {
                ++i;
                continue;
            }
            if (i < s.size() && s[i] == close) {
                ++i;
                return true;
            }
            return false;
        }
        return false;
    }
    const size_t start = i;
    while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' &&
           !std::isspace(static_cast<unsigned char>(s[i]))) {
        ++i;
    }
    return i > start;
}

/* Extracts a balanced top-level object value for `key` from a JSON line. */
[[maybe_unused]] std::string extract_json_object_field(const std::string& line, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = line.find(needle);
    if (pos == std::string::npos) return {};
    pos = line.find(':', pos + needle.size());
    if (pos == std::string::npos) return {};
    ++pos;
    while (pos < line.size() && std::isspace(static_cast<unsigned char>(line[pos]))) ++pos;
    if (pos >= line.size() || line[pos] != '{') return {};
    const size_t start = pos;
    size_t i = pos;
    if (!skip_json_value(line, i)) return {};
    return line.substr(start, i - start);
}

enum class FieldLookup { Absent, Found, Malformed };

/* Exact top-level member scan of one JSON object. Unlike
 * extract_json_object_field() this distinguishes "absent" from "present but
 * malformed", so a bad `arguments` value is rejected instead of silently
 * becoming an empty argument set. */
FieldLookup find_top_level_member(const std::string& line, std::string_view key,
                                  std::string& out) {
    size_t i = 0;
    skip_ws(line, i);
    if (i >= line.size() || line[i] != '{') return FieldLookup::Malformed;
    ++i;
    skip_ws(line, i);
    if (i < line.size() && line[i] == '}') {
        ++i;
        skip_ws(line, i);
        return i == line.size() ? FieldLookup::Absent : FieldLookup::Malformed;
    }
    while (i < line.size()) {
        skip_ws(line, i);
        std::string name;
        if (!parse_json_string_at(line, i, name)) return FieldLookup::Malformed;
        skip_ws(line, i);
        if (i >= line.size() || line[i] != ':') return FieldLookup::Malformed;
        ++i;
        skip_ws(line, i);
        const size_t start = i;
        if (!skip_json_value(line, i)) return FieldLookup::Malformed;
        if (name == key) {
            out = line.substr(start, i - start);
            return FieldLookup::Found;
        }
        skip_ws(line, i);
        if (i < line.size() && line[i] == ',') {
            ++i;
            continue;
        }
        if (i < line.size() && line[i] == '}') {
            ++i;
            skip_ws(line, i);
            return i == line.size() ? FieldLookup::Absent : FieldLookup::Malformed;
        }
        return FieldLookup::Malformed;
    }
    return FieldLookup::Malformed;
}

bool parse_args_object(std::string_view s, JsonArgs& out) {
    size_t i = 0;
    skip_ws(s, i);
    if (i >= s.size() || s[i] != '{') return false;
    ++i;
    skip_ws(s, i);
    if (i < s.size() && s[i] == '}') {
        ++i;
        skip_ws(s, i);
        return i == s.size();
    }
    while (i < s.size()) {
        skip_ws(s, i);
        std::string key;
        if (!parse_json_string_at(s, i, key)) return false;
        skip_ws(s, i);
        if (i >= s.size() || s[i] != ':') return false;
        ++i;
        skip_ws(s, i);
        if (i < s.size() && s[i] == '"') {
            std::string value;
            if (!parse_json_string_at(s, i, value)) return false;
            out.strings[key] = value;
            out.raw[key] = value;
        } else {
            const size_t start = i;
            if (!skip_json_value(s, i)) return false;
            const std::string token(s.substr(start, i - start));
            out.raw[key] = token;
            if (!token.empty()) {
                char* end = nullptr;
                const double d = std::strtod(token.c_str(), &end);
                if (end != nullptr && *end == '\0') out.numbers[key] = d;
            }
        }
        skip_ws(s, i);
        if (i < s.size() && s[i] == ',') {
            ++i;
            continue;
        }
        if (i < s.size() && s[i] == '}') {
            ++i;
            break;
        }
        return false;
    }
    skip_ws(s, i);
    return i == s.size();
}

bool is_hex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

std::string to_upper(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (const char c : in) {
        out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    return out;
}

/* =========================================================================
 * CLIENT SCOPE (TOL-08 federation isolation).
 *
 * Every connection is a client. All mutable per-client state (conversation
 * ledger, chat-session map, operator inbox, default memory store, intent
 * queue) lives under one private directory keyed by the sanitized client id,
 * so two clients in the same process cannot read each other's state. The id
 * comes from the MCP `initialize` clientInfo.name, or a per-call `client_id`
 * argument; it is a namespace, not a credential.
 * ========================================================================= */

/* The only MCP protocol revision this bridge implements. A client that asks
 * for another revision is answered with this one (the MCP negotiation rule:
 * the server replies with the version it supports and the client decides
 * whether to continue), never with a crash or a silent version echo. */
inline constexpr std::string_view kMcpSupportedProtocol = "2025-11-25";

std::string sanitize_client_id(std::string_view raw) {
    std::string out;
    out.reserve(std::min<size_t>(raw.size(), 64));
    for (const char c : raw) {
        if (out.size() >= 64) break;
        const bool ok = std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == '-';
        out.push_back(ok ? c : '_');
    }
    if (out.empty()) out = "stdio";
    return out;
}

struct ClientScope {
    std::string id;
    std::string state_root;
    std::string conversation_db;
    std::string chat_sessions_db;
    std::string inbox_db;
    std::string memory_store;
    std::string queue_path;
    std::string session_id;
    /* Per-client protocol negotiation (TOL-08): the requested revision, the
     * one this server implements, and a typed status. Kept on the scope so a
     * second client's initialize can never overwrite the first client's
     * negotiation record. */
    std::string requested_protocol;
    std::string negotiated_protocol = std::string(kMcpSupportedProtocol);
    std::string protocol_status    = "default"; /* exact | server-supported | malformed | default */
    std::string declared_authority;            /* authority token from initialize/_meta */
    /* Federation role and lease bookkeeping (Plan 23 §2/§5). The registry is
     * the authority; these fields are the per-scope projection reported by
     * harness_client_state. */
    std::string federation_role      = "none";
    std::string federation_authority;
    uint64_t    lease_epoch          = 0;
    std::string lease_id;
    uint64_t    initialize_count   = 0;
    uint64_t    tool_calls         = 0;
    std::unique_ptr<cyber::control::ConversationStore> store;
    std::map<std::string, std::unique_ptr<cyber::inbox::OperatorInbox>> inboxes;
    std::map<std::string, cyber::inbox::WaitCursor>                      inbox_cursors;
};

/* One `hns_` session id per client state root, persisted so a restarted bridge
 * resumes the same receipt chain instead of minting a fresh session. The id is
 * a namespace, not a credential (see ClientScope). The file is created with
 * O_EXCL so two concurrent bridges on one root agree on a single id. */
std::string load_or_create_session_id(const std::string& state_root) {
    const std::string path = state_root + "/session.hns";
    {
        std::ifstream in(path, std::ios::binary);
        std::string id;
        if (in && std::getline(in, id)) {
            while (!id.empty() && (id.back() == '\r' || id.back() == '\n' || id.back() == ' ')) {
                id.pop_back();
            }
            if (cyber::metrology::is_receipt_hns_id(id)) return id;
        }
    }
    const std::string fresh = cyber::core::generate_hns_id();
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd >= 0) {
        const std::string line = fresh + "\n";
        ssize_t written = 0;
        while (written < static_cast<ssize_t>(line.size())) {
            const ssize_t n = ::write(fd, line.data() + written,
                                     line.size() - static_cast<size_t>(written));
            if (n <= 0) break;
            written += n;
        }
        ::close(fd);
        return fresh;
    }
    /* Lost the creation race (or an unwritable root): re-read the winner. */
    std::ifstream in(path, std::ios::binary);
    std::string id;
    if (in && std::getline(in, id) && cyber::metrology::is_receipt_hns_id(id)) return id;
    return fresh;
}

std::shared_ptr<ClientScope> make_client_scope(const std::string& root, std::string_view raw_id) {
    auto scope = std::make_shared<ClientScope>();
    scope->id         = sanitize_client_id(raw_id);
    scope->state_root = root + "/" + scope->id;
    std::error_code ec;
    std::filesystem::create_directories(scope->state_root, ec);
    scope->conversation_db  = scope->state_root + "/conversation.db";
    scope->chat_sessions_db = scope->state_root + "/chat_sessions.db";
    scope->inbox_db         = scope->state_root + "/operator_inbox.db";
    scope->memory_store     = scope->state_root + "/memory.db";
    scope->queue_path       = scope->state_root + "/conductor_intents.jsonl";
    scope->session_id       = load_or_create_session_id(scope->state_root);
    return scope;
}

/* Resolve a per-client relative path. An absolute path is explicit caller
 * intent and is left alone; a relative one can never escape the client root. */
std::string client_path(const ClientScope& scope, const std::string& value,
                        const std::string& default_rel) {
    const std::string chosen = value.empty() ? default_rel : value;
    const std::filesystem::path p(chosen);
    if (p.is_absolute()) return chosen;
    return (std::filesystem::path(scope.state_root) / p).lexically_normal().string();
}

bool is_control_plan_tool(std::string_view name) {    return name == "harness_set_objective" || name == "harness_set_narrative" ||
           name == "harness_update_reward" || name == "harness_enqueue_task" ||
           name == "harness_control" || name == "harness_phase_dag_set" ||
           name == "harness_sync_narratives";
}

/* ABI command name for a tool. harness_control derives it from the verb. */
std::string abi_command_for(std::string_view tool, const JsonArgs& args) {
    if (tool == "harness_control") {
        return to_upper(args.get("verb", args.get("command", args.get("action", args.get("op")))));
    }
    if (tool == "harness_set_objective") return "SET_OBJECTIVE";
    if (tool == "harness_set_narrative") return "SET_NARRATIVE";
    if (tool == "harness_update_reward") return "UPDATE_REWARD";
    if (tool == "harness_enqueue_task") return "ENQUEUE_TASK";
    if (tool == "harness_phase_dag_set") return "PHASE_DAG_SET";
    if (tool == "harness_sync_narratives") return "SYNC_NARRATIVES";
    return {};
}

struct ToolExecResult {
    bool        ok = false;
    int         error_code = 0;
    std::string error_message;
    std::string receipt_json;
    std::string result_json;
};

ToolExecResult tool_fail(int code, std::string message) {
    ToolExecResult r;
    r.ok = false;
    r.error_code = code;
    r.error_message = std::move(message);
    return r;
}

std::string sql_text(std::string_view v) {
    std::string out = "'";
    for (const char c : v) {
        if (c == '\'') {
            out += "''";
        } else {
            out.push_back(c);
        }
    }
    out.push_back('\'');
    return out;
}

int exec_sql(sqlite3* db, const std::string& sql, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    char* msg = nullptr;
    const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &msg);
    if (rc != SQLITE_OK) err = msg ? std::string(msg) : std::string(api.errmsg(db));
    if (msg) api.free(msg);
    return rc;
}

int query_text1(sqlite3* db, const std::string& sql, std::string& out, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* st = nullptr;
    int rc = api.prepare_v2(db, sql.c_str(), static_cast<int>(sql.size()), &st, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return rc;
    }
    rc = api.step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char* t = api.column_text(st, 0);
        const int n = api.column_bytes(st, 0);
        out.assign(t ? reinterpret_cast<const char*>(t) : "", t ? static_cast<size_t>(n) : 0u);
    }
    api.finalize(st);
    return rc;
}

int query_int1(sqlite3* db, const std::string& sql, int64_t& out, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* st = nullptr;
    int rc = api.prepare_v2(db, sql.c_str(), static_cast<int>(sql.size()), &st, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return rc;
    }
    rc = api.step(st);
    if (rc == SQLITE_ROW) out = api.column_int64(st, 0);
    api.finalize(st);
    return rc;
}

/* Appends one hash-chained event row. Callers hold the single writer. */
int append_event(sqlite3* db, std::string_view kind, const std::string& payload,
                 uint64_t& seq_out, std::string& err) {
    std::string prev;
    int rc = query_text1(db, "SELECT event_sha256 FROM events ORDER BY lamport_seq DESC LIMIT 1", prev, err);
    if (rc == SQLITE_DONE) {
        prev.assign(64, '0');
    } else if (rc != SQLITE_ROW && rc != SQLITE_OK) {
        return rc;
    }
    int64_t last_seq = 0;
    std::string qerr;
    rc = query_int1(db, "SELECT COALESCE(MAX(lamport_seq),0) FROM events", last_seq, qerr);
    if (rc != SQLITE_ROW && rc != SQLITE_OK && rc != SQLITE_DONE) {
        err = qerr;
        return rc;
    }
    const uint64_t seq = static_cast<uint64_t>(last_seq) + 1u;
    const uint64_t ts  = cyber::core::now_ns();
    const std::string sha = cyber::core::sha256_hex(
        prev + "|" + std::string(kind) + "|" + payload + "|" +
        std::to_string(seq) + "|" + std::to_string(ts));
    const std::string event_id = "EVT-" + sha.substr(0, 16);
    const std::string sql =
        "INSERT INTO events(event_id,lamport_seq,event_kind,payload_json,prev_sha256,event_sha256,ts_ns) VALUES(" +
        sql_text(event_id) + "," + std::to_string(seq) + "," + sql_text(kind) + "," +
        sql_text(payload) + "," + sql_text(prev) + "," + sql_text(sha) + "," +
        std::to_string(ts) + ");";
    rc = exec_sql(db, sql, err);
    if (rc == SQLITE_OK) seq_out = seq;
    return rc;
}

/* =========================================================================
 * RECEIPT CHAIN (Plan 23 REQ-A23-07/19/21, Plan 11 §2 `cyber.receipt.v3`).
 *
 * One `hns_` session id per connection, one hash-chained receipt per tool call
 * (success AND denial). `prev_receipt_sha256` is the previous receipt of the
 * same session; the all-zero hash is only the genesis link of a chain. Each
 * receipt is appended to `<client-state-root>/receipts.v3.jsonl`, and a restart
 * resumes the chain from the journal tail instead of minting a new session.
 *
 * `receipt_sha256` is sha256 over the canonical receipt body WITHOUT the
 * `receipt_sha256` member: strip `,"receipt_sha256":"<64-hex>"` and the closing
 * brace, re-add `}`, hash. `receipt_id` is derived from (hns_id, lamport_seq).
 * ========================================================================= */

std::string denial_class_name(int error_code) {
    switch (error_code) {
        case -32700: return "PARSE_ERROR";
        case -32600: return "INVALID_REQUEST";
        case -32601: return "METHOD_NOT_FOUND";
        case -32602: return "INVALID_PARAMS";
        case -32603: return "INTERNAL_ERROR";
        case -32001: return "NODATA";
        case -32002: return "UNAUTHORIZED";
        case -32003: return "RATE_LIMITED";
        case -32004: return "SANDBOX_DENIED";
        case -32800: return "CANCELLED";
        default:     return error_code < 0 ? "DENIED" : "ERROR";
    }
}

/* A denial receipt carries a taxonomy token, never the presented payload.
 * Long hex/base64-looking runs are replaced before the token is bounded, so a
 * signature or key embedded in an error message cannot reach the receipt. */
std::string denial_reason_token(std::string_view message) {
    std::string redacted;
    redacted.reserve(message.size());
    size_t i = 0;
    while (i < message.size()) {
        size_t run = 0;
        while (i + run < message.size() &&
               std::isxdigit(static_cast<unsigned char>(message[i + run]))) {
            ++run;
        }
        if (run >= 32) {
            redacted += "<redacted:hex>";
            i += run;
            continue;
        }
        redacted.push_back(message[i]);
        ++i;
    }
    std::string token;
    token.reserve(std::min<size_t>(redacted.size(), 96));
    for (const char c : redacted) {
        if (token.size() >= 96) break;
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' ||
            c == '-' || c == ':') {
            token.push_back(c);
        } else if (!token.empty() && token.back() != '-') {
            token.push_back('-');
        }
    }
    while (!token.empty() && token.back() == '-') token.pop_back();
    return token.empty() ? std::string("unspecified") : token;
}

struct ReceiptFields {
    std::string hns_id;
    std::string client_id;
    std::string tool;
    std::string args_sha256;
    std::string result_sha256;
    std::string prev_receipt_sha256;
    std::string verdict;
    std::string denial_class;
    std::string denial_reason;
    std::string journal_state;
    std::string abi_control_receipt;
    uint64_t    lamport_seq = 0;
    int         error_code  = 0;
};

std::string receipt_id_for(const std::string& hns_id, uint64_t seq) {
    return "RCP-" + cyber::core::sha256_hex(hns_id + "|" + std::to_string(seq)).substr(0, 16);
}

std::string receipt_body(const ReceiptFields& f) {
    /* Plan 23 §5 / Plan 11 §5: MCP-call fields extend the schema through the
     * metrics[] payload, never as private top-level members. */
    std::string payload =
        "{\"args_sha256\":\"" + f.args_sha256 + "\"" +
        ",\"client_identity\":\"" + json_escape(f.client_id) + "\"" +
        ",\"error_code\":" + std::to_string(f.error_code) +
        ",\"journal_state\":\"" + json_escape(f.journal_state) + "\"" +
        ",\"result_sha256\":\"" + f.result_sha256 + "\"" +
        ",\"tool\":\"" + json_escape(f.tool) + "\"";
    if (f.error_code != 0) {
        payload += ",\"denial_class\":\"" + json_escape(f.denial_class) + "\"" +
                   ",\"denial_reason\":\"" + json_escape(f.denial_reason) + "\"" +
                   ",\"redacted\":true";
    }
    if (!f.abi_control_receipt.empty()) {
        payload += ",\"control_receipt\":" + f.abi_control_receipt;
    }
    payload += "}";

    std::string out;
    out.reserve(1800);
    out += "{\"schema\":\"cyber.receipt.v3\"";
    out += ",\"receipt_id\":\"" + receipt_id_for(f.hns_id, f.lamport_seq) + "\"";
    out += ",\"lamport_seq\":" + std::to_string(f.lamport_seq);
    out += ",\"project_id\":\"NODATA:no-project-toml\"";
    out += ",\"git_rev\":\"NODATA:no-git\"";
    out += ",\"hns_id\":\"" + json_escape(f.hns_id) + "\"";
    /* MCP calls are receipted at the verification phase. */
    out += ",\"phase\":\"P5\"";
    out += ",\"producer_plane\":\"cyber_mcp\"";
    /* No independent verifier is bound in-process: typed absence, never a
     * self-graded plane pair. */
    out += ",\"judge_plane\":\"NODATA:no-independent-judge\"";
    out += ",\"producer_sha256\":\"NODATA:no-binary-sha\"";
    out += ",\"analysis_script_digest\":\"NODATA:no-analysis-script\"";
    out += ",\"verdict\":\"" + json_escape(f.verdict) + "\"";
    out += ",\"metrics\":[{\"metric\":\"mcp.tool_call\",\"unit\":\"count\",\"stat\":null,"
           "\"n\":1,\"ci_lo\":null,\"ci_hi\":null,\"mde\":0.02,\"state\":\"OBSERVED\","
           "\"payload\":" + payload + "}]";
    /* Fixed v3 blocks with typed absence instead of inferred values. */
    out += ",\"control\":\"NODATA:no-control-block\"";
    out += ",\"energy\":{\"joules\":null,\"joules_source\":\"NODATA:rapl-unprivileged\","
           "\"cpu_seconds\":null,\"thermal\":{\"max_c\":null,\"throttle_pct\":null,"
           "\"state\":\"NODATA:no-hwmon\"}}";
    out += ",\"rights\":{\"rights_tag\":\"NODATA:not-tagged\",\"license\":\"\","
           "\"provenance\":[],\"export_eligible\":false}";
    out += ",\"statistics\":{\"n\":0,\"ci_lo\":null,\"ci_hi\":null,"
           "\"ci_method\":\"NODATA:no-statistics\",\"mde\":0.02,"
           "\"test\":\"NODATA:no-test\",\"e_value\":null,\"power\":null}";
    out += ",\"transfer\":\"NODATA:no-transfer\"";
    /* Unsigned unless a signing key is bound (Plan 11 §2 block requirement). */
    out += ",\"signature\":\"NODATA:unsigned-no-signing-key\"";
    out += ",\"cutwire_proofs\":[]";
    out += ",\"prev_receipt_sha256\":\"" + f.prev_receipt_sha256 + "\"";
    out += "}";
    return out;
}

struct ReceiptChainHead {
    std::string last_sha256;
    uint64_t    seq    = 0;
    bool        loaded = false;
};

class McpReceiptChain {
public:
    std::string append(const std::string& hns_id, const std::string& client_id,
                       std::string_view tool, const std::string& args_json,
                       const std::string& result_json, std::string_view verdict,
                       int error_code = 0, std::string_view denial_reason = {},
                       const std::string& abi_receipt = {},
                       const std::string& journal_path = {}) {
        std::lock_guard<std::mutex> lk(mu_);
        ReceiptChainHead& head = heads_[hns_id];
        if (!head.loaded) load_head(head, journal_path);

        ReceiptFields f;
        f.hns_id             = hns_id;
        f.client_id          = client_id;
        f.tool               = std::string(tool);
        f.args_sha256        = cyber::core::sha256_hex(args_json);
        f.verdict            = std::string(verdict);
        f.error_code         = error_code;
        f.denial_class       = error_code != 0 ? denial_class_name(error_code) : std::string();
        f.denial_reason      = error_code != 0 ? denial_reason_token(denial_reason)
                                              : std::string();
        f.result_sha256      = error_code != 0
            ? cyber::core::sha256_hex("DENIED|" + std::to_string(error_code) + "|" +
                                      f.denial_reason)
            : cyber::core::sha256_hex(result_json);
        f.prev_receipt_sha256 = head.seq == 0 ? std::string(64, '0') : head.last_sha256;
        f.lamport_seq        = head.seq + 1u;
        f.abi_control_receipt = abi_receipt;

        std::ofstream journal;
        if (!journal_path.empty()) {
            journal.open(journal_path, std::ios::app | std::ios::binary);
            f.journal_state = journal ? "OK:appended" : "NODATA:receipt-journal-unwritable";
        } else {
            f.journal_state = "NODATA:no-journal-path";
        }

        /* Seal through the one canonical receipt.v3 implementation (Plan 11
         * §2) so the fixed key order and receipt_sha256 are exactly what the
         * shared validator recomputes. */
        std::string receipt;
        std::string sha;
        std::string seal_error;
        if (!cyber::metrology::seal_receipt_v3(receipt_body(f), &receipt, &sha,
                                              &seal_error)) {
            std::fprintf(stderr, "cyber-mcp: NODATA:receipt-seal-failed:%s\n",
                         seal_error.c_str());
            /* Never emit an unsealed/unparseable receipt: fall back to a
             * minimal typed-absence receipt on the same chain position. */
            ReceiptFields minimal;
            minimal.hns_id             = f.hns_id;
            minimal.lamport_seq        = f.lamport_seq;
            minimal.prev_receipt_sha256 = f.prev_receipt_sha256;
            minimal.args_sha256        = f.args_sha256;
            minimal.result_sha256      = f.result_sha256;
            minimal.tool               = "NODATA:receipt-unavailable";
            minimal.client_id          = "NODATA:no-client";
            minimal.verdict            = "NODATA:receipt-seal-failed";
            minimal.journal_state      = "NODATA:receipt-seal-failed";
            std::string fallback_error;
            if (!cyber::metrology::seal_receipt_v3(receipt_body(minimal), &receipt, &sha,
                                                  &fallback_error)) {
                std::fprintf(stderr, "cyber-mcp: NODATA:receipt-fallback-failed:%s\n",
                             fallback_error.c_str());
                receipt.clear();
                sha.clear();
            }
        }
        if (journal && !receipt.empty()) {
            journal << receipt << '\n';
            journal.flush();
        }
        if (!sha.empty()) head.last_sha256 = sha;
        head.seq = f.lamport_seq;
        return receipt;
    }

private:
    /* Resume from the journal tail. A tail that is not a receipt never resets
     * the chain to the zero hash: it chains to the exact bytes observed so a
     * corrupted/truncated journal stays visible instead of silently forking. */
    static void load_head(ReceiptChainHead& head, const std::string& journal_path) {
        head.loaded = true;
        if (journal_path.empty()) return;
        std::ifstream in(journal_path, std::ios::binary);
        if (!in) return;
        std::string line;
        std::string last;
        uint64_t lines = 0;
        while (std::getline(in, line)) {
            if (line.empty()) continue;
            ++lines;
            last = line;
        }
        if (last.empty()) return;
        const cyber::json::ParseResult parsed = cyber::json::parse(last, 64);
        std::string sha;
        uint64_t seq = 0;
        if (parsed.ok && parsed.value.kind == cyber::json::Value::Kind::Object &&
            cyber::json::read_string(parsed.value, "receipt_sha256", &sha) &&
            cyber::json::read_uint64(parsed.value, "lamport_seq", &seq) && sha.size() == 64) {
            head.last_sha256 = sha;
            head.seq         = seq;
            return;
        }
        head.last_sha256 = cyber::core::sha256_hex(last);
        head.seq         = lines;
    }

    std::mutex mu_;
    std::map<std::string, ReceiptChainHead> heads_;
};

/* One process-wide session for callers that execute a tool outside the MCP
 * connection loop (the truthfulness unit test links execute_tool directly).
 * The id is minted once per process, never per call. */
const std::string& process_mcp_session_id() {
    static const std::string id = cyber::core::generate_hns_id();
    return id;
}

McpReceiptChain& process_receipt_chain() {
    static McpReceiptChain chain;
    return chain;
}

std::string build_receipt(std::string_view tool, const std::string& args_json,
                          const std::string& result_json, const std::string& abi_receipt) {
    return process_receipt_chain().append(process_mcp_session_id(), "NODATA:no-client",
                                         tool, args_json, result_json, "ACCEPTED", 0, {},
                                         abi_receipt);
}

std::vector<double> parse_number_array(const std::string& token) {
    std::vector<double> out;
    const size_t lb = token.find('[');
    const size_t rb = token.rfind(']');
    if (lb == std::string::npos || rb == std::string::npos || rb <= lb) return out;
    size_t i = lb + 1;
    while (i < rb) {
        while (i < rb && (std::isspace(static_cast<unsigned char>(token[i])) || token[i] == ',')) ++i;
        const size_t start = i;
        while (i < rb && token[i] != ',' && !std::isspace(static_cast<unsigned char>(token[i]))) ++i;
        if (i == start) break;
        const std::string part = token.substr(start, i - start);
        char* end = nullptr;
        const double d = std::strtod(part.c_str(), &end);
        if (end == nullptr || *end != '\0') return {};
        out.push_back(d);
    }
    return out;
}

/* Parses "A:B,C;D:A" (or newline separated) into DAG nodes. */
bool parse_dag_spec(std::string_view spec, std::vector<cyber::control::WorkOrderNode>& out,
                    std::string& err) {
    out.clear();
    std::string item;
    auto flush = [&]() -> bool {
        // trim
        size_t a = 0, b = item.size();
        while (a < b && std::isspace(static_cast<unsigned char>(item[a]))) ++a;
        while (b > a && std::isspace(static_cast<unsigned char>(item[b - 1]))) --b;
        if (a == b) return true;
        const std::string_view node(item.data() + a, b - a);
        const size_t colon = node.find(':');
        cyber::control::WorkOrderNode n;
        n.id = std::string(node.substr(0, colon));
        while (!n.id.empty() && std::isspace(static_cast<unsigned char>(n.id.back()))) n.id.pop_back();
        if (n.id.empty()) {
            err = "empty-stage-name";
            return false;
        }
        if (colon != std::string_view::npos) {
            std::string_view deps = node.substr(colon + 1);
            size_t start = 0;
            while (start <= deps.size()) {
                const size_t comma = deps.find(',', start);
                const size_t end = (comma == std::string_view::npos) ? deps.size() : comma;
                std::string dep(deps.substr(start, end - start));
                size_t da = 0, db = dep.size();
                while (da < db && std::isspace(static_cast<unsigned char>(dep[da]))) ++da;
                while (db > da && std::isspace(static_cast<unsigned char>(dep[db - 1]))) --db;
                if (db > da) n.depends_on.push_back(dep.substr(da, db - da));
                if (comma == std::string_view::npos) break;
                start = comma + 1;
            }
        }
        out.push_back(std::move(n));
        return true;
    };
    for (const char c : spec) {
        if (c == ';' || c == '\n') {
            if (!flush()) return false;
            item.clear();
        } else {
            item.push_back(c);
        }
    }
    if (!flush()) return false;
    return !out.empty();
}

ToolExecResult execute_tool(std::string_view tool, const std::string& arguments_json,
                            cyber::storage::AsyncWalWriter* wal) {
    if (!is_control_plan_tool(tool)) {
        return tool_fail(-32601, "Tool not found: " + std::string(tool));
    }
    JsonArgs args;
    if (!arguments_json.empty() && !parse_args_object(arguments_json, args)) {
        return tool_fail(-32602, "Invalid params: malformed arguments object");
    }

    const std::string signer    = args.get("signer");
    const std::string signature = args.get("signature");
    if (signer.empty() || !is_hex64(signature)) {
        /* Fail closed: no ledger write and no ACCEPTED receipt. */
        return tool_fail(-32002, "UNAUTHORIZED:missing-or-invalid-signed-command");
    }
    if (wal == nullptr) {
        return tool_fail(-32603, "Internal error: control ledger unavailable");
    }

    const std::string command = abi_command_for(tool, args);
    if (tool == "harness_control" &&
        command != "PAUSE" && command != "RESUME" && command != "STOP") {
        return tool_fail(-32602, "Invalid params: control verb must be PAUSE, RESUME or STOP");
    }

    /* Reuse the signed control ABI for structural validation + control receipt. */
    const std::string envelope =
        "{\"command\":\"" + json_escape(command) + "\",\"signer\":\"" +
        json_escape(signer) + "\",\"signature\":\"" + signature + "\"}";
    char abi_buf[1024]{};
    const int abi_rc = cyber_control_submit(envelope.data(),
                                            static_cast<uint32_t>(envelope.size()),
                                            abi_buf, sizeof(abi_buf));
    if (abi_rc == CYBER_ABI_EMALFORMED || abi_rc == CYBER_ABI_EINVAL) {
        return tool_fail(-32602, "Invalid params: signed control payload rejected");
    }
    if (abi_rc <= 0) {
        return tool_fail(-32002, "UNAUTHORIZED:control-command-rejected");
    }
    const std::string abi_receipt(abi_buf, static_cast<size_t>(abi_rc));

    /* Pre-validate expensive/structured arguments so failures are typed
     * -32602 instead of an internal persistence error. */
    if (tool == "harness_set_narrative") {
        const std::string text = args.get("text", args.get("narrative"));
        if (text.empty()) return tool_fail(-32602, "Invalid params: narrative text is empty");
    }
    if (tool == "harness_enqueue_task") {
        const std::string phase = to_upper(args.get("phase", "P3"));
        const std::string gran  = to_upper(args.get("granularity", "FILE"));
        const std::string status = to_upper(args.get("status", "READY"));
        const bool phase_ok = phase == "P0" || phase == "P1" || phase == "P2" ||
                              phase == "P3" || phase == "P4" || phase == "P5" || phase == "P6";
        const bool gran_ok = gran == "MACRO" || gran == "FILE" ||
                             gran == "SYMBOL" || gran == "HOLE";
        const bool status_ok = status == "READY" || status == "WAITING_DEPS" ||
                               status == "WAITING_LEASE" || status == "RUNNING" ||
                               status == "VERIFYING" || status == "SEALED" ||
                               status == "FAILED" || status == "CONFLICT" ||
                               status == "NCR_FILED" || status == "SUPERSEDED";
        if (!phase_ok) return tool_fail(-32602, "Invalid params: phase must be P0..P6");
        if (!gran_ok) return tool_fail(-32602, "Invalid params: granularity must be MACRO/FILE/SYMBOL/HOLE");
        if (!status_ok) return tool_fail(-32602, "Invalid params: unknown task status");
        if (status == "FAILED" && args.get("failure_reason").empty()) {
            return tool_fail(-32602, "Invalid params: FAILED task requires a typed failure_reason");
        }
    }
    if (tool == "harness_set_objective") {
        if (args.has_number("reward_weight")) {
            const double w = args.get_number("reward_weight");
            if (!std::isfinite(w) || w < 0.0 || w > 1.0e6) {
                return tool_fail(-32602, "Invalid params: reward_weight must be finite, non-negative and bounded");
            }
        }
    }
    if (tool == "harness_update_reward") {
        std::vector<double> weights;
        if (args.has_number("reward_weight")) {
            weights.push_back(args.get_number("reward_weight"));
        } else if (args.has("weights")) {
            weights = parse_number_array(args.raw.at("weights"));
        }
        if (weights.empty()) return tool_fail(-32602, "Invalid params: no reward weights supplied");
        double sum = 0.0;
        for (const double w : weights) {
            if (!std::isfinite(w) || w < 0.0) {
                return tool_fail(-32602, "Invalid params: reward weights must be finite and non-negative");
            }
            sum += w;
        }
        if (!std::isfinite(sum) || sum > 1.0e6) {
            return tool_fail(-32602, "Invalid params: reward weight sum exceeds bound");
        }
    }
    if (tool == "harness_phase_dag_set") {
        const std::string spec = args.get("spec", args.get("dag"));
        if (spec.empty()) return tool_fail(-32602, "Invalid params: empty phase DAG spec");
        std::vector<cyber::control::WorkOrderNode> nodes;
        std::string parse_err;
        if (!parse_dag_spec(spec, nodes, parse_err)) {
            return tool_fail(-32602, "Invalid params: bad phase DAG spec: " + parse_err);
        }
        const auto kahn = cyber::control::kahn_topo_sort(nodes);
        if (!kahn.acyclic) {
            return tool_fail(-32602, "Invalid params: cyclic phase DAG: " + kahn.error);
        }
    }

    std::string result_json;
    std::string ledger_error;
    const cyber::storage::WriteResult wr = wal->run_sync(
        [&](sqlite3* db, std::string& e) -> int {
            const uint64_t ts = cyber::core::now_ns();
            uint64_t event_seq = 0;
            int rc = SQLITE_OK;

            if (tool == "harness_set_objective") {
                const std::string oid = args.get("objective_id");
                if (oid.empty()) { e = "missing objective_id"; return SQLITE_ERROR; }
                std::string text = args.get("text", args.get("narrative", args.get("title")));
                std::string clause = args.get("clause_sha256");
                if (clause.empty()) {
                    if (text.empty()) { e = "missing mission clause text"; return SQLITE_ERROR; }
                    clause = cyber::core::sha256_hex(text);
                }
                std::string existing;
                std::string qerr;
                const int q = query_text1(
                    db, "SELECT clause_sha256 FROM mission_clauses WHERE clause_sha256=" +
                            sql_text(clause), existing, qerr);
                if (q == SQLITE_DONE) {
                    rc = exec_sql(db,
                        "INSERT INTO mission_clauses(clause_sha256,source,text,status,created_ns,updated_ns) VALUES(" +
                            sql_text(clause) + ",'mcp'," + sql_text(text) + ",'ACTIVE'," +
                            std::to_string(ts) + "," + std::to_string(ts) + ");", e);
                    if (rc != SQLITE_OK) return rc;
                } else if (q != SQLITE_ROW && q != SQLITE_OK) {
                    e = qerr; return q;
                }
                const std::string title  = args.get("title", oid);
                const std::string metric = args.get("target_metric", "harness_objective");
                const double reward = args.has_number("reward_weight") ? args.get_number("reward_weight") : 1.0;
                if (!std::isfinite(reward) || reward < 0.0 || reward > 1.0e6) {
                    e = "invalid reward_weight"; return SQLITE_ERROR;
                }
                rc = exec_sql(db,
                    "INSERT INTO objectives(objective_id,clause_sha256,title,target_metric,reward_weight,stop_point,status,created_ns,updated_ns) VALUES(" +
                        sql_text(oid) + "," + sql_text(clause) + "," + sql_text(title) + "," +
                        sql_text(metric) + "," + std::to_string(reward) + ",NULL,'ACTIVE'," +
                        std::to_string(ts) + "," + std::to_string(ts) +
                        ") ON CONFLICT(objective_id) DO UPDATE SET clause_sha256=excluded.clause_sha256,title=excluded.title,target_metric=excluded.target_metric,reward_weight=excluded.reward_weight,updated_ns=excluded.updated_ns;", e);
                if (rc != SQLITE_OK) return rc;
                const std::string payload =
                    "{\"event\":\"OBJECTIVE_SET\",\"objective_id\":\"" + json_escape(oid) +
                    "\",\"clause_sha256\":\"" + clause + "\"}";
                rc = append_event(db, "OBJECTIVE_SET", payload, event_seq, e);
                if (rc != SQLITE_OK) return rc;
                result_json = "{\"objective_id\":\"" + json_escape(oid) +
                              "\",\"clause_sha256\":\"" + clause +
                              "\",\"status\":\"ACTIVE\",\"lamport_seq\":" +
                              std::to_string(event_seq) + "}";
            } else if (tool == "harness_set_narrative") {
                const std::string text = args.get("text", args.get("narrative"));
                if (text.empty()) { e = "empty narrative"; return SQLITE_ERROR; }
                const std::string clause = cyber::core::sha256_hex(text);
                rc = exec_sql(db,
                    "INSERT INTO mission_clauses(clause_sha256,source,text,status,created_ns,updated_ns) VALUES(" +
                        sql_text(clause) + ",'mcp'," + sql_text(text) + ",'ACTIVE'," +
                        std::to_string(ts) + "," + std::to_string(ts) +
                        ") ON CONFLICT(clause_sha256) DO UPDATE SET status='ACTIVE',updated_ns=excluded.updated_ns;", e);
                if (rc != SQLITE_OK) return rc;
                const std::string payload =
                    "{\"event\":\"NARRATIVE_SET\",\"clause_sha256\":\"" + clause + "\"}";
                rc = append_event(db, "NARRATIVE_SET", payload, event_seq, e);
                if (rc != SQLITE_OK) return rc;
                result_json = "{\"clause_sha256\":\"" + clause + "\",\"content_addressed\":true,\"lamport_seq\":" +
                              std::to_string(event_seq) + "}";
            } else if (tool == "harness_update_reward") {
                const std::string oid = args.get("objective_id");
                if (oid.empty()) { e = "missing objective_id"; return SQLITE_ERROR; }
                double weight = 0.0;
                if (args.has_number("reward_weight")) {
                    weight = args.get_number("reward_weight");
                } else {
                    for (const double w : parse_number_array(args.raw.at("weights"))) weight += w;
                }
                rc = exec_sql(db,
                    "UPDATE objectives SET reward_weight=" + std::to_string(weight) +
                        ",updated_ns=" + std::to_string(ts) +
                        " WHERE objective_id=" + sql_text(oid) + ";", e);
                if (rc != SQLITE_OK) return rc;
                if (cyber::sqlite::Api::get().changes(db) == 0) {
                    e = "unknown objective_id"; return SQLITE_ERROR;
                }
                const std::string payload =
                    "{\"event\":\"REWARD_UPDATED\",\"objective_id\":\"" + json_escape(oid) +
                    "\",\"reward_weight\":" + std::to_string(weight) + "}";
                rc = append_event(db, "REWARD_UPDATED", payload, event_seq, e);
                if (rc != SQLITE_OK) return rc;
                result_json = "{\"objective_id\":\"" + json_escape(oid) +
                              "\",\"reward_weight\":" + std::to_string(weight) +
                              ",\"lamport_seq\":" + std::to_string(event_seq) + "}";
            } else if (tool == "harness_enqueue_task") {
                const std::string phase = to_upper(args.get("phase", "P3"));
                const std::string gran  = to_upper(args.get("granularity", "FILE"));
                const std::string file  = args.get("file", args.get("target_path"));
                const std::string sym   = args.get("symbol");
                if (file.empty()) { e = "missing file/target_path"; return SQLITE_ERROR; }
                const std::string status = to_upper(args.get("status", "READY"));
                const std::string failure_reason = args.get("failure_reason");
                if (status == "FAILED" && failure_reason.empty()) {
                    e = "FAILED task requires failure_reason"; return SQLITE_ERROR;
                }
                const std::string dedup = cyber::core::sha256_hex(
                    phase + "|" + gran + "|" + file + "|" + sym);
                const std::string task_id = "TSK-" + dedup.substr(0, 16);
                const std::string pillar = args.get("pillar", "core");
                rc = exec_sql(db,
                    "INSERT OR IGNORE INTO tasks(task_id,dedup_key,phase,granularity,status,pillar,target_path,target_cid,priority_q16,attempts,max_attempts,result_sha256,created_ns,updated_ns) VALUES(" +
                        sql_text(task_id) + "," + sql_text(dedup) + "," + sql_text(phase) + "," +
                        sql_text(gran) + "," + sql_text(status) + "," + sql_text(pillar) + "," +
                        sql_text(file) + ",0,32768,0,5,NULL," + std::to_string(ts) + "," +
                        std::to_string(ts) + ");", e);
                if (rc != SQLITE_OK) return rc;
                const bool deduplicated = cyber::sqlite::Api::get().changes(db) == 0;
                const std::string payload =
                    "{\"event\":\"TASK_ENQUEUED\",\"task_id\":\"" + task_id +
                    "\",\"dedup_key\":\"" + dedup + "\",\"status\":\"" + status +
                    "\",\"deduplicated\":" + (deduplicated ? "true" : "false") +
                    ",\"failure_reason\":\"" + json_escape(failure_reason) + "\"}";
                rc = append_event(db, deduplicated ? "TASK_DEDUPED" : "TASK_ENQUEUED",
                                  payload, event_seq, e);
                if (rc != SQLITE_OK) return rc;
                result_json = "{\"task_id\":\"" + task_id + "\",\"dedup_key\":\"" + dedup +
                              "\",\"deduplicated\":" + (deduplicated ? "true" : "false") +
                              ",\"lamport_seq\":" + std::to_string(event_seq) + "}";
            } else if (tool == "harness_control") {
                const std::string verb = command;
                rc = exec_sql(db,
                    "INSERT OR REPLACE INTO daemon_state(key,value,lamport_seq,updated_ns) VALUES('control_verb'," +
                        sql_text(verb) + "," + std::to_string(ts) + "," + std::to_string(ts) + ");", e);
                if (rc != SQLITE_OK) return rc;
                const std::string payload =
                    "{\"event\":\"CONTROL\",\"verb\":\"" + verb + "\"}";
                rc = append_event(db, "CONTROL_" + verb, payload, event_seq, e);
                if (rc != SQLITE_OK) return rc;
                result_json = "{\"verb\":\"" + verb + "\",\"state\":\"" + verb +
                              "\",\"lamport_seq\":" + std::to_string(event_seq) + "}";
            } else if (tool == "harness_phase_dag_set") {
                const std::string base = args.get("dag_id", "default");
                const std::string name = args.get("name", base);
                const std::string spec = args.get("spec", args.get("dag"));
                std::vector<cyber::control::WorkOrderNode> nodes;
                std::string parse_err;
                if (!parse_dag_spec(spec, nodes, parse_err)) {
                    e = "bad phase DAG spec: " + parse_err; return SQLITE_ERROR;
                }
                const auto kahn = cyber::control::kahn_topo_sort(nodes);
                if (!kahn.acyclic) { e = "cyclic phase DAG: " + kahn.error; return SQLITE_ERROR; }
                const std::string versioned = base + ":v" + std::to_string(ts);
                const std::string spec_sha = cyber::core::sha256_hex(spec);
                rc = exec_sql(db,
                    "INSERT INTO custom_phase_dags(dag_id,name,spec_toml,spec_sha256,active,updated_ns) VALUES(" +
                        sql_text(versioned) + "," + sql_text(name) + "," + sql_text(spec) + "," +
                        sql_text(spec_sha) + ",1," + std::to_string(ts) + ");", e);
                if (rc != SQLITE_OK) return rc;
                rc = exec_sql(db,
                    "UPDATE custom_phase_dags SET active=0 WHERE name=" + sql_text(name) +
                        " AND dag_id!=" + sql_text(versioned) + ";", e);
                if (rc != SQLITE_OK) return rc;
                std::string topo;
                for (const auto& id : kahn.order) {
                    if (!topo.empty()) topo += ",";
                    topo += "\"" + json_escape(id) + "\"";
                }
                const std::string payload =
                    "{\"event\":\"PHASE_DAG_SET\",\"dag_id\":\"" + json_escape(versioned) +
                    "\",\"spec_sha256\":\"" + spec_sha + "\"}";
                rc = append_event(db, "PHASE_DAG_SET", payload, event_seq, e);
                if (rc != SQLITE_OK) return rc;
                result_json = "{\"dag_id\":\"" + json_escape(versioned) +
                              "\",\"spec_sha256\":\"" + spec_sha +
                              "\",\"stages\":" + std::to_string(nodes.size()) +
                              ",\"topo_order\":[" + topo + "],\"lamport_seq\":" +
                              std::to_string(event_seq) + "}";
            } else if (tool == "harness_sync_narratives") {
                int64_t total = 0, active = 0, superseded = 0, watermark = 0;
                std::string qerr;
                if (query_int1(db, "SELECT COUNT(*) FROM mission_clauses", total, qerr) != SQLITE_ROW ||
                    query_int1(db, "SELECT COUNT(*) FROM mission_clauses WHERE status='ACTIVE'", active, qerr) != SQLITE_ROW ||
                    query_int1(db, "SELECT COUNT(*) FROM mission_clauses WHERE status='SUPERSEDED'", superseded, qerr) != SQLITE_ROW ||
                    query_int1(db, "SELECT COALESCE(MAX(updated_ns),0) FROM mission_clauses", watermark, qerr) != SQLITE_ROW) {
                    e = qerr.empty() ? "mission clause query failed" : qerr;
                    return SQLITE_ERROR;
                }
                if (watermark == 0) watermark = static_cast<int64_t>(ts);
                rc = exec_sql(db,
                    "INSERT OR REPLACE INTO daemon_state(key,value,lamport_seq,updated_ns) VALUES('mission_clause_watermark'," +
                        sql_text(std::to_string(watermark)) + "," + std::to_string(ts) + "," +
                        std::to_string(ts) + ");", e);
                if (rc != SQLITE_OK) return rc;
                const std::string payload =
                    "{\"event\":\"NARRATIVES_SYNCED\",\"total\":" + std::to_string(total) +
                    ",\"active\":" + std::to_string(active) +
                    ",\"superseded\":" + std::to_string(superseded) +
                    ",\"watermark\":" + std::to_string(watermark) + "}";
                rc = append_event(db, "NARRATIVES_SYNCED", payload, event_seq, e);
                if (rc != SQLITE_OK) return rc;
                result_json = "{\"total\":" + std::to_string(total) +
                              ",\"active\":" + std::to_string(active) +
                              ",\"superseded\":" + std::to_string(superseded) +
                              ",\"watermark\":" + std::to_string(watermark) +
                              ",\"lamport_seq\":" + std::to_string(event_seq) + "}";
            } else {
                e = "no ledger handler";
                return SQLITE_ERROR;
            }
            return SQLITE_OK;
        });
    if (!wr.ok()) {
        ledger_error = wr.error;
        return tool_fail(-32603, "Internal error: WAL write failed: " + ledger_error);
    }

    ToolExecResult out;
    out.ok = true;
    out.error_code = 0;
    out.result_json = result_json;
    out.receipt_json = build_receipt(tool, arguments_json, result_json, abi_receipt);
    return out;
}

/* =========================================================================
 * READ-ONLY / INSPECTION tool execution.
 *
 * Every branch maps to a real in-process engine. A tool whose backend is not
 * bound returns -32001 NODATA:<reason>; it never fabricates a measurement.
 * Signed-only mutating tools are gated here too: an unsigned call is -32002
 * before any backend is consulted.
 * ========================================================================= */

struct McpReadContext {
    cyber::kg::SemanticLatticeDaemon*   lattice   = nullptr;
    struct ReadOnlyLedger*             wal       = nullptr;
    cyber::upgrade::ChatEventProjector* projector = nullptr;
    struct ReadOnlyRing*               ring      = nullptr;
    ClientScope*                       client    = nullptr;
    std::string                        repo_root = ".";
    /* Durable fleet store path (--fleet-db / $CYBER_MCP_FLEET_DB). Resolved in
     * main; the harness_fleet_list tool attaches read-only through it. */
    std::string                        fleet_db_path;
    /* Derived frontier WAL path for Plan 39 turn-DAG mirroring from the
     * daemon/control DB path. Empty leaves ConversationStore default-inert. */
    std::string                        frontier_db_path;
    /* Live model limit table (ctxm::LimitRegistry) and the selected provider /
     * model it was resolved for. Populated in main from config/providers.toml
     * (per-model windows included) plus any discovery; a query tool derives its
     * token ceiling from this instead of a literal. */
    cyber::ctxm::LimitRegistry*        limits   = nullptr;
    std::string                        provider;
    std::string                        model;
    /* Single-flight on-demand index state for `lattice` (see
     * ensure_lattice_indexed). Null when no lattice is attached. */
    struct LatticeIndexState*          lattice_index = nullptr;
};

/* -------------------------------------------------------------------------
 * On-demand lattice index.
 *
 * SemanticLatticeDaemon::start() no longer scans the whole repository when
 * CYBER_LATTICE_LAZY_START=1 (cyber-mcp sets it): a 20 s eager scan used to
 * run before the first JSON-RPC line was read. The first tool that actually
 * needs the graph performs exactly one bounded sync_delta() instead; the
 * per-file / total-byte / file-count / replay-RSS guards inside sync_delta
 * still apply. A sync that makes no progress (over-bound, refused, or
 * cancelled before any epoch is published) leaves the typed reason below and
 * callers answer NODATA - the graph is never presented as complete.
 * ------------------------------------------------------------------------- */
struct LatticeIndexState {
    std::mutex  mu;
    bool        attempted  = false;
    bool        indexed    = false;
    std::string reason     = "NODATA:lattice-not-indexed:not-requested";
    size_t      files      = 0;
    uint64_t    epoch      = 0;
    double      elapsed_ms = 0.0;
};

bool ensure_lattice_indexed(cyber::kg::SemanticLatticeDaemon& lattice,
                            LatticeIndexState& state) {
    std::lock_guard<std::mutex> lk(state.mu);
    if (state.indexed) return true;
    if (state.attempted) return false;
    state.attempted = true;
    const auto t0 = std::chrono::steady_clock::now();
    /* The very first sync has no published epoch, so no reader can have pinned
     * a generation: apply the delta to the replayed head in place, exactly as
     * the eager startup path does, instead of cloning a second head. Once the
     * watcher has published an epoch, use the copy-on-write commit. */
    const bool first_sync = lattice.graph_epoch() == 0;
    const cyber::kg::LiveDeltaStats stats = lattice.sync_delta(first_sync);
    state.files  = lattice.tracked_file_count();
    state.epoch  = stats.graph_epoch;
    state.elapsed_ms = std::chrono::duration<double, std::milli>(
                           std::chrono::steady_clock::now() - t0).count();
    if (stats.graph_epoch > 0 && stats.completed()) {
        /* An empty repository is still a completed index: sync_delta bumps
         * the epoch even with zero files, so "indexed" is epoch-bound, not
         * file-count-bound. */
        state.indexed = true;
        state.reason  = "OK:lattice-indexed";
    } else {
        /* Carry the sync's own typed reason verbatim. A cut (scan bound,
         * memory, cancel) is never reported as a generic no-progress. */
        const std::string token =
            stats.reason.empty() ? std::string("sync-no-progress") : stats.reason;
        state.reason =
            "NODATA:lattice-not-indexed:" + token +
            " (raise CYBER_LATTICE_MAX_SCAN_FILES / CYBER_LATTICE_MAX_SCAN_MIB / "
            "CYBER_LATTICE_REPLAY_MAX_MIB; see cyber-lattice stderr)";
        if (!stats.detail.empty()) {
            state.reason += " [" + stats.detail + "]";
        }
    }
    return state.indexed;
}

/* Tool names whose handler reads the live lattice. The set is explicit so a
 * status/chat/inbox call never pays for a repository scan it does not use. */
bool tool_needs_lattice(std::string_view name) {
    static constexpr std::string_view kLatticeTools[] = {
        "harness_rdf_query",         "harness_cognitive_status",
        "harness_gnn_salience",      "harness_kg_query",
        "harness_kg_gap_plan",       "harness_architecture_blueprint",
        "harness_multihop_query",    "harness_axiomatic_design",
        "harness_failure_analytics", "harness_mcts_plan",
        "harness_tesseract_status",  "harness_hpc_audit",
        "harness_minimax_gan",
    };
    for (const auto tool : kLatticeTools) {
        if (name == tool) return true;
    }
    return false;
}

std::string jstr(std::string_view s) { return "\"" + json_escape(s) + "\""; }
std::string jbool(bool b) { return b ? "true" : "false"; }

/* Hard row caps for unbounded list tools. 0 or an unparsable override falls
 * back to the default; the value is itself bounded so an env var can never
 * turn a cap into "unbounded". */
constexpr size_t kDefaultMemoryQueryRowCap = 500;
constexpr size_t kDefaultInboxPendingRowCap = 200;

size_t row_cap_from_env(const char* name, size_t fallback) {
    const char* raw = std::getenv(name);
    if (raw == nullptr || *raw == '\0') return fallback;
    char* end = nullptr;
    const unsigned long long value = std::strtoull(raw, &end, 10);
    if (end == raw || *end != '\0' || value == 0) return fallback;
    return static_cast<size_t>(std::min<unsigned long long>(value, 1000000ull));
}

std::string bounded_str(std::string_view s, size_t max_len) {
    if (s.size() <= max_len) return std::string(s);
    return std::string(s.substr(0, max_len)) + "...";
}

/* One read-only view of a SQLite ledger.
 *
 * Reading a live WAL database through SQLite necessarily writes reader marks
 * into the -shm wal-index, which changes its mtime. To keep the daemon's
 * files byte- and mtime-identical, MCP reads a private snapshot instead:
 * control.db and its -wal prefix are copied to a temp directory and opened
 * there with `mode=ro`. The snapshot is refreshed only when the source
 * signature (size + mtime of db/-wal) changes, and a torn copy is rejected and
 * retried. The original is never opened for writing, created or truncated. */
struct ReadOnlyLedger {
    explicit ReadOnlyLedger(std::string path) : path_(std::move(path)) {}
    ~ReadOnlyLedger() {
        std::error_code ec;
        if (!snapshot_dir_.empty()) std::filesystem::remove_all(snapshot_dir_, ec);
    }
    ReadOnlyLedger(const ReadOnlyLedger&) = delete;
    ReadOnlyLedger& operator=(const ReadOnlyLedger&) = delete;

    const std::string& db_path() const noexcept { return path_; }

    bool present() const {
        std::error_code ec;
        return std::filesystem::exists(path_, ec) && !ec;
    }

    const std::string& snapshot() const {
        refresh_snapshot_if_needed();
        return snapshot_db_;
    }

    cyber::storage::ReadOnlyConnection open_reader() const {
        return cyber::storage::ReadOnlyConnection(snapshot());
    }

    uint64_t wal_size_bytes() const {
        std::error_code ec;
        const auto n = std::filesystem::file_size(path_ + "-wal", ec);
        return ec ? 0u : static_cast<uint64_t>(n);
    }

    /* A read-only attach performs no commits, checkpoints or busy retries. */
    uint64_t commit_count() const noexcept { return 0; }
    uint64_t checkpoint_count() const noexcept { return 0; }
    uint64_t busy_error_count() const noexcept { return 0; }

private:
    static std::string read_prefix(const std::string& path, size_t n) {
        std::ifstream in(path, std::ios::binary);
        if (!in) return {};
        std::string out(n, '\0');
        in.read(out.data(), static_cast<std::streamsize>(n));
        out.resize(static_cast<size_t>(in.gcount()));
        return out;
    }

    std::string compute_signature() const {
        std::error_code ec;
        const auto db_size = std::filesystem::file_size(path_, ec);
        const auto db_time = std::filesystem::last_write_time(path_, ec).time_since_epoch().count();
        const auto wal_size = std::filesystem::file_size(path_ + "-wal", ec);
        const auto wal_time =
            std::filesystem::last_write_time(path_ + "-wal", ec).time_since_epoch().count();
        return std::to_string(db_size) + ":" + std::to_string(db_time) + ":" +
               std::to_string(wal_size) + ":" + std::to_string(wal_time);
    }

    void refresh_snapshot_if_needed() const {
        if (!present()) throw std::runtime_error("NODATA:control-ledger-absent");
        const std::string signature = compute_signature();
        if (!snapshot_db_.empty() && signature == signature_) return;

        for (int attempt = 0; attempt < 5; ++attempt) {
            std::error_code ec;
            if (!snapshot_dir_.empty()) std::filesystem::remove_all(snapshot_dir_, ec);
            static std::atomic<uint64_t> seq{0};
            snapshot_dir_ =
                (std::filesystem::temp_directory_path() /
                 ("cyber-mcp-ro-" + std::to_string(::getpid()) + "-" +
                  std::to_string(seq.fetch_add(1, std::memory_order_relaxed))))
                    .string();
            std::filesystem::create_directories(snapshot_dir_, ec);
            if (ec) throw std::runtime_error("NODATA:control-snapshot-dir:" + ec.message());

            const std::string db_copy = snapshot_dir_ + "/control.db";
            const std::string wal_src = path_ + "-wal";
            const std::string wal_copy = snapshot_dir_ + "/control.db-wal";

            const std::string wal_prefix_before = read_prefix(wal_src, 32);
            const auto wal_size_before = std::filesystem::file_size(wal_src, ec);
            const auto db_time_before =
                std::filesystem::last_write_time(path_, ec).time_since_epoch().count();

            std::filesystem::copy_file(path_, db_copy,
                                       std::filesystem::copy_options::overwrite_existing, ec);
            if (ec) continue;
            if (!wal_prefix_before.empty()) {
                std::filesystem::copy_file(wal_src, wal_copy,
                                           std::filesystem::copy_options::overwrite_existing, ec);
                if (ec) continue;
            }

            const auto db_time_after =
                std::filesystem::last_write_time(path_, ec).time_since_epoch().count();
            const auto wal_size_after = std::filesystem::file_size(wal_src, ec);
            const std::string wal_prefix_after = read_prefix(wal_src, 32);
            if (db_time_before != db_time_after || wal_size_before != wal_size_after ||
                wal_prefix_before != wal_prefix_after) {
                continue; /* the source moved while copying; retry */
            }
            snapshot_db_ = db_copy;
            signature_   = signature;
            return;
        }
        throw std::runtime_error("NODATA:control-snapshot-unstable");
    }

    std::string          path_;
    mutable std::string  snapshot_dir_;
    mutable std::string  snapshot_db_;
    mutable std::string  signature_;
};

/* ---- Read-only memory recall --------------------------------------------
 *
 * `db_path` must be a private read-only view (a ReadOnlyLedger snapshot) or a
 * store with no live writer: it is opened `mode=ro` + `query_only`, so the
 * query can never create, write or checkpoint it. Two real on-disk shapes are
 * accepted, detected from sqlite_master:
 *   - UniversalMemory (`solved_units`): returns the unit id. Superseded and
 *     quarantined units are never returned (state 2/3).
 *   - the ingested agent-memory ledger (`records`): returns the record's
 *     sha256, its stable unit id.
 * A missing store, a missing table or a drifted schema yields no ids - the
 * caller keeps the absence typed - never a fabricated unit. */
std::vector<std::string> recall_memory_units_ro(const std::string& db_path,
                                                std::string_view query,
                                                std::size_t k = 5) {
    std::vector<std::string> ids;
    if (db_path.empty() || k == 0) return ids;

    /* Same token rule as the grounding query: lowercase alnum/underscore runs
     * of at least 3 chars, minus stopwords. Only these reach the SQL literal,
     * so the LIKE pattern is quote-safe. */
    static constexpr std::string_view kStop[] = {
        "the", "and", "for", "with", "that", "this", "what", "where", "when", "why",
        "how", "does", "did", "from", "into", "about", "can", "you", "are", "was",
        "were", "has", "have", "not", "its", "all", "any"};
    std::vector<std::string> tokens;
    {
        std::string cur;
        auto flush = [&] {
            if (cur.size() >= 3) {
                bool stop = false;
                for (const std::string_view word : kStop) {
                    if (cur == word) { stop = true; break; }
                }
                if (!stop) tokens.push_back(cur);
            }
            cur.clear();
        };
        for (const char raw : query) {
            const unsigned char c = static_cast<unsigned char>(raw);
            if (std::isalnum(c) != 0 || raw == '_') {
                cur.push_back(static_cast<char>(std::tolower(c)));
            } else {
                flush();
            }
        }
        flush();
    }
    const auto like_escape_token = [](std::string_view token) {
        std::string out;
        for (const char c : token) {
            if (c == '%' || c == '_' || c == '\\') out.push_back('\\');
            out.push_back(c);
        }
        return out;
    };

    try {
        cyber::storage::ReadOnlyConnection db(db_path);
        const auto table_exists = [&db](const char* name) {
            std::string found;
            const std::string sql = "SELECT name FROM sqlite_master WHERE type='table' AND name='" +
                                    std::string(name) + "'";
            return db.query_string(sql, found, nullptr) == SQLITE_OK && !found.empty();
        };

        std::string sql;
        std::vector<std::string> text_columns;
        bool from_records = false;
        if (table_exists("solved_units")) {
            sql = "SELECT id, problem, approach, tags FROM solved_units WHERE state IN (0,1)";
            text_columns = {"problem", "approach", "tags"};
        } else if (table_exists("records")) {
            sql = "SELECT sha256, text FROM records WHERE 1=1";
            text_columns = {"text"};
            from_records = true;
        } else {
            return ids;
        }
        if (!tokens.empty()) {
            sql += " AND (";
            for (std::size_t i = 0; i < tokens.size(); ++i) {
                if (i != 0) sql += " OR ";
                sql += "(";
                for (std::size_t c = 0; c < text_columns.size(); ++c) {
                    if (c != 0) sql += " OR ";
                    sql += text_columns[c] + " LIKE '%" + like_escape_token(tokens[i]) +
                           "%' ESCAPE '\\'";
                }
                sql += ")";
            }
            sql += ")";
        }
        sql += from_records ? " ORDER BY ts_ms DESC, rowid DESC LIMIT 200"
                            : " ORDER BY CASE state WHEN 1 THEN 0 ELSE 1 END, created_ns DESC,"
                              " id ASC LIMIT 200";

        std::vector<std::vector<std::string>> rows;
        if (db.query_rows(sql, rows, nullptr) != SQLITE_OK) return ids;

        struct Scored {
            int         score = 0;
            std::string id;
        };
        std::vector<Scored> ranked;
        for (const auto& row : rows) {
            if (row.empty() || row[0].empty()) continue;
            std::string haystack;
            for (std::size_t c = 1; c < row.size(); ++c) {
                haystack += row[c];
                haystack.push_back('\n');
            }
            for (char& ch : haystack) {
                ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            }
            int score = 0;
            for (const std::string& token : tokens) {
                if (haystack.find(token) != std::string::npos) ++score;
            }
            if (!tokens.empty() && score == 0) continue;
            ranked.push_back(Scored{score, row[0]});
        }
        std::sort(ranked.begin(), ranked.end(), [](const Scored& a, const Scored& b) {
            if (a.score != b.score) return a.score > b.score;
            return a.id < b.id;
        });
        for (const Scored& hit : ranked) {
            if (ids.size() >= k) break;
            bool duplicate = false;
            for (const std::string& existing : ids) {
                if (existing == hit.id) { duplicate = true; break; }
            }
            if (!duplicate) ids.push_back(hit.id);
        }
    } catch (const std::exception&) {
        ids.clear();
    }
    return ids;
}

/* ---- SPSC ring layout probes -------------------------------------------
 * The v2 flight-recorder ABI (Plan 30 U10) renames the ring header to
 * head_/tail_/ring_slots and widens the 64-byte frame. cyber-mcp is a
 * read-only observer and must keep compiling against either layout: member
 * presence is detected with concepts, never assumed, and a v2-only field that
 * the running ABI does not carry is reported as typed NODATA by name. */
template <typename R>
concept RingHasHead = requires(const R& r) { r.head.load(std::memory_order_acquire); };
template <typename R>
concept RingHasHeadUnderscore =
    requires(const R& r) { r.head_.load(std::memory_order_acquire); };
template <typename R>
concept RingHasTail = requires(const R& r) { r.tail.load(std::memory_order_acquire); };
template <typename R>
concept RingHasTailUnderscore =
    requires(const R& r) { r.tail_.load(std::memory_order_acquire); };
template <typename R>
concept RingHasSlots = requires(const R& r) { r.slots[0]; };
template <typename R>
concept RingHasRingSlots = requires(const R& r) { r.ring_slots[0]; };

template <typename R>
uint64_t ring_load_head(const R& r) {
    if constexpr (RingHasHead<R>) {
        return r.head.load(std::memory_order_acquire);
    } else if constexpr (RingHasHeadUnderscore<R>) {
        return r.head_.load(std::memory_order_acquire);
    } else {
        static_assert(RingHasHead<R>, "SPSC ring exposes neither head nor head_");
        return 0;
    }
}

template <typename R>
uint64_t ring_load_tail(const R& r) {
    if constexpr (RingHasTail<R>) {
        return r.tail.load(std::memory_order_acquire);
    } else if constexpr (RingHasTailUnderscore<R>) {
        return r.tail_.load(std::memory_order_acquire);
    } else {
        static_assert(RingHasTail<R>, "SPSC ring exposes neither tail nor tail_");
        return 0;
    }
}

template <typename R>
const auto& ring_slot_at(const R& r, uint64_t index) {
    if constexpr (RingHasSlots<R>) {
        return r.slots[index];
    } else {
        static_assert(RingHasRingSlots<R>, "SPSC ring exposes neither slots nor ring_slots");
        return r.ring_slots[index];
    }
}

template <typename F>
concept FrameHasTsNs = requires(const F& f) { f.ts_ns; };
template <typename F>
concept FrameHasTsMonoNs = requires(const F& f) { f.ts_mono_ns; };
template <typename F>
concept FrameHasCrc32c = requires(const F& f) { f.crc32c; };
template <typename F>
concept FrameHasPhaseId = requires(const F& f) {
    { f.phase_id } -> std::convertible_to<uint32_t>;
};
template <typename F>
concept FrameHasRssMib = requires(const F& f) {
    { f.rss_mib } -> std::convertible_to<uint32_t>;
};
template <typename F>
concept FrameHasVramUsedMib = requires(const F& f) {
    { f.vram_used_mib } -> std::convertible_to<uint32_t>;
};
template <typename F>
concept FrameHasGpuTempDeciC = requires(const F& f) {
    { f.gpu_temp_deci_c } -> std::convertible_to<uint32_t>;
};
template <typename F>
concept FrameHasTokensPerSecX10 = requires(const F& f) {
    { f.tokens_per_sec_x10 } -> std::convertible_to<uint32_t>;
};
template <typename F>
concept FrameHasEnergyUjDelta = requires(const F& f) {
    { f.energy_uj_delta } -> std::convertible_to<uint64_t>;
};
template <typename F>
concept FrameHasHeapAllocCount = requires(const F& f) {
    { f.heap_alloc_count } -> std::convertible_to<uint64_t>;
};

/* One ABI-neutral view of the newest ring frame. A field the running ABI does
 * not carry stays empty so the status surface can name the exact missing hook
 * instead of printing a zero. */
struct RingFrameView {
    uint64_t lamport_seq = 0;
    uint64_t ts_ns       = 0;
    uint32_t event_kind  = 0;
    bool     crc_checked = false;
    bool     crc_valid   = false;
    std::optional<uint32_t> phase_id;
    std::optional<uint32_t> rss_mib;
    std::optional<uint32_t> vram_used_mib;
    std::optional<uint32_t> gpu_temp_deci_c;
    std::optional<uint32_t> tokens_per_sec_x10;
    std::optional<uint64_t> energy_uj_delta;
    std::optional<uint64_t> heap_alloc_count;
};

template <typename F>
RingFrameView view_frame(const F& f) {
    RingFrameView v;
    v.lamport_seq = static_cast<uint64_t>(f.lamport_seq);
    if constexpr (FrameHasTsNs<F>) {
        v.ts_ns = static_cast<uint64_t>(f.ts_ns);
    } else if constexpr (FrameHasTsMonoNs<F>) {
        v.ts_ns = static_cast<uint64_t>(f.ts_mono_ns);
    }
    /* event_kind bit 31 is the v2 layout tag, not part of the kind. */
    v.event_kind = static_cast<uint32_t>(f.event_kind) & CYBER_EVT_KIND_MASK;
    if constexpr (FrameHasCrc32c<F>) {
        if (f.crc32c != 0) {
            v.crc_checked = true;
            v.crc_valid =
                cyber::core::crc32c_hw(&f, offsetof(F, crc32c), 0u) == f.crc32c;
        }
    }
    if constexpr (FrameHasPhaseId<F>) v.phase_id = static_cast<uint32_t>(f.phase_id);
    if constexpr (FrameHasRssMib<F>) v.rss_mib = static_cast<uint32_t>(f.rss_mib);
    if constexpr (FrameHasVramUsedMib<F>) {
        v.vram_used_mib = static_cast<uint32_t>(f.vram_used_mib);
    }
    if constexpr (FrameHasGpuTempDeciC<F>) {
        v.gpu_temp_deci_c = static_cast<uint32_t>(f.gpu_temp_deci_c);
    }
    if constexpr (FrameHasTokensPerSecX10<F>) {
        v.tokens_per_sec_x10 = static_cast<uint32_t>(f.tokens_per_sec_x10);
    }
    if constexpr (FrameHasEnergyUjDelta<F>) {
        v.energy_uj_delta = static_cast<uint64_t>(f.energy_uj_delta);
    }
    if constexpr (FrameHasHeapAllocCount<F>) {
        v.heap_alloc_count = static_cast<uint64_t>(f.heap_alloc_count);
    }
    return v;
}

/* Read-only mmap of the daemon SPSC telemetry ring. O_RDONLY + PROT_READ:
 * an absent or short file is a typed NODATA, never a create/truncate. */
struct ReadOnlyRing {
    ReadOnlyRing() = default;
    ~ReadOnlyRing() {
        if (map_ != nullptr) ::munmap(map_, bytes_);
    }
    ReadOnlyRing(const ReadOnlyRing&) = delete;
    ReadOnlyRing& operator=(const ReadOnlyRing&) = delete;

    bool attach(const std::string& path, std::string& err) {
        if (ring_ != nullptr) return true;
        path_ = path; /* the configured source is reported even when absent */
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            err = "NODATA:ring-absent";
            return false;
        }
        struct stat st {};
        if (::fstat(fd, &st) != 0 ||
            static_cast<size_t>(st.st_size) < sizeof(CyberSpscRing)) {
            ::close(fd);
            err = "NODATA:ring-too-small";
            return false;
        }
        void* m = ::mmap(nullptr, sizeof(CyberSpscRing), PROT_READ, MAP_SHARED, fd, 0);
        ::close(fd);
        if (m == MAP_FAILED) {
            err = "NODATA:ring-mmap-failed";
            return false;
        }
        map_    = m;
        bytes_  = sizeof(CyberSpscRing);
        ring_   = static_cast<const CyberSpscRing*>(m);
        path_   = path;
        return true;
    }

    bool attached() const noexcept { return ring_ != nullptr; }
    const std::string& path() const noexcept { return path_; }

    uint64_t head() const { return ring_ ? ring_load_head(*ring_) : 0; }
    uint64_t tail() const { return ring_ ? ring_load_tail(*ring_) : 0; }
    uint64_t depth() const {
        const uint64_t h = head();
        const uint64_t t = tail();
        if (h < t) return 0;
        return std::min<uint64_t>(h - t, CYBER_SPSC_RING_SLOTS);
    }

    /* Newest produced frame. head is monotonic; the producer release-stores it
     * after writing the slot, so read head -> slot -> head again and reject the
     * snapshot when the producer wrapped over it mid-read. */
    std::optional<RingFrameView> latest() const {
        if (ring_ == nullptr) return std::nullopt;
        for (int attempt = 0; attempt < 3; ++attempt) {
            const uint64_t h = head();
            if (h == 0) return std::nullopt;
            const auto& slot =
                ring_slot_at(*ring_, (h - 1u) & (CYBER_SPSC_RING_SLOTS - 1u));
            using Slot = std::remove_cvref_t<decltype(slot)>;
            const Slot copy = slot;
            const uint64_t h2 = head();
            if (h2 - h >= CYBER_SPSC_RING_SLOTS) continue;
            /* v2 slots share the 64-byte slot with v1 but alias every field
             * from offset 20 on. Decode only the layout the tag announces. */
            if constexpr (std::is_same_v<Slot, CyberTelemetryFrame>) {
                if (cyber_frame_is_v2(&copy)) {
                    cyber_telemetry_frame_v2_t v2{};
                    std::memcpy(&v2, &copy, sizeof v2);
                    return view_frame(v2);
                }
            }
            return view_frame(copy);
        }
        return std::nullopt; /* the slot was overwritten while reading */
    }

    std::string json() const {
        if (!attached()) return jstr("NODATA:ring-absent");
        std::string out = "{\"attached\":true,\"head\":" + std::to_string(head()) +
                          ",\"tail\":" + std::to_string(tail()) +
                          ",\"depth\":" + std::to_string(depth()) +
                          ",\"bytes\":" + std::to_string(bytes_);
        if (const auto frame = latest()) {
            out += ",\"latest_lamport_seq\":" + std::to_string(frame->lamport_seq) +
                   ",\"latest_event_kind\":" + std::to_string(frame->event_kind);
        }
        out += "}";
        return out;
    }

    std::string summary() const {
        if (!attached()) return "NODATA:ring-absent";
        return "head=" + std::to_string(head()) + " tail=" + std::to_string(tail()) +
               " depth=" + std::to_string(depth());
    }

private:
    void*                  map_  = nullptr;
    uint64_t               bytes_ = 0;
    const CyberSpscRing*   ring_ = nullptr;
    std::string            path_;
};

ToolExecResult read_ok(std::string json) {
    ToolExecResult r;
    r.ok = true;
    r.error_code = 0;
    r.result_json = std::move(json);
    return r;
}

ToolExecResult read_nodata(std::string reason) {
    return tool_fail(-32001, "NODATA:" + reason);
}

/* =========================================================================
 * harness_status: one read-only snapshot of the observation sources.
 *
 * Every reported field carries a SourceChip-style state:
 *   LIVE                       fresh, measured value
 *   STALE[:reason]             the source exists but the sample is old
 *   NODATA:<reason>            no producer for this field in the running ABI
 * A field the running SPSC frame layout does not carry is named exactly
 * (abi-v1-no-<field>) instead of being printed as a zero. The v2 flight
 * recorder (Plan 30 U10, include/cyber/harness_abi.h) adds phase_id, rss_mib,
 * vram_used_mib, gpu_temp_deci_c, tokens_per_sec_x10, energy_uj_delta and
 * heap_alloc_count. A v2 slot is decoded when its event_kind carries
 * CYBER_EVT_LAYOUT_V2; a field whose value is the typed sentinel is reported as
 * NODATA:<field>-sentinel, never as LIVE and never as 0.
 * ========================================================================= */

constexpr uint64_t kRingLiveWindowNs   = 5ull * 1000ull * 1000ull * 1000ull;
constexpr uint64_t kLedgerLiveWindowNs = 60ull * 1000ull * 1000ull * 1000ull;

std::string field_json(std::string_view state, std::string value, std::string_view source) {
    return "{\"state\":" + jstr(state) + ",\"value\":" + std::move(value) +
           ",\"source\":" + jstr(source) + "}";
}

std::string nodata_field(std::string_view reason, std::string_view source = "spsc-ring") {
    return field_json("NODATA:" + std::string(reason), "null", source);
}

std::string ring_state(const ReadOnlyRing& ring, const std::optional<RingFrameView>& frame) {
    if (!ring.attached()) return "NODATA:ring-absent";
    if (!frame) return "NODATA:ring-empty-or-torn";
    if (frame->crc_checked && !frame->crc_valid) return "NODATA:ring-frame-crc-mismatch";
    const uint64_t now = cyber::core::now_ns();
    if (frame->ts_ns == 0 || now < frame->ts_ns) return "STALE:frame-timestamp-unusable";
    return (now - frame->ts_ns) <= kRingLiveWindowNs ? "LIVE" : "STALE";
}

struct LedgerRead {
    bool     present = false;
    bool     opened  = false;
    std::string state;
    uint64_t max_event_seq  = 0;
    uint64_t event_count    = 0;
    uint64_t newest_state_ns = 0;
    std::string error;
    std::vector<std::array<std::string, 3>> state_rows; /* key, value, updated_ns */
};

LedgerRead read_ledger_status(const ReadOnlyLedger& ledger) {
    LedgerRead out;
    out.present = ledger.present();
    if (!out.present) {
        out.state = "NODATA:control-ledger-absent";
        return out;
    }
    try {
        cyber::storage::ReadOnlyConnection rd = ledger.open_reader();
        out.opened = true;
        std::string err;
        int64_t seq = 0;
        int rc = rd.query_int64("SELECT COALESCE(MAX(lamport_seq),0) FROM events", seq, &err);
        /* ReadOnlyConnection::query_int64 returns SQLITE_OK after reading the row. */
        if (rc != SQLITE_OK) {
            out.state = "NODATA:control-ledger-schema-absent";
            out.error = bounded_str(err, 160);
            return out;
        }
        out.max_event_seq = seq > 0 ? static_cast<uint64_t>(seq) : 0;
        int64_t count = 0;
        if (rd.query_int64("SELECT COUNT(*) FROM events", count, &err) == SQLITE_OK &&
            count > 0) {
            out.event_count = static_cast<uint64_t>(count);
        }
        std::vector<std::vector<std::string>> rows;
        if (rd.query_rows("SELECT key, value, updated_ns FROM daemon_state ORDER BY key LIMIT 32",
                          rows, &err) == SQLITE_OK) {
            for (const auto& row : rows) {
                if (row.size() < 3) continue;
                out.state_rows.push_back({row[0], bounded_str(row[1], 200), row[2]});
                try {
                    const uint64_t ts = std::stoull(row[2]);
                    if (ts > out.newest_state_ns) out.newest_state_ns = ts;
                } catch (const std::exception&) {
                    /* a non-numeric stamp is not a freshness signal */
                }
            }
        }
        const uint64_t now = cyber::core::now_ns();
        if (out.newest_state_ns == 0 || now < out.newest_state_ns) {
            out.state = "STALE:no-daemon-state-update";
        } else {
            out.state = (now - out.newest_state_ns) <= kLedgerLiveWindowNs ? "LIVE" : "STALE";
        }
    } catch (const std::exception& e) {
        out.state = "NODATA:control-ledger-unreadable";
        out.error = bounded_str(e.what(), 160);
    }
    return out;
}

struct StatusInputs {
    const ReadOnlyRing*   ring      = nullptr;
    const ReadOnlyLedger* ledger    = nullptr;
    std::string           ring_path;
    std::string           ledger_path;
    std::string           client_id;
    uint64_t              kg_epoch = 0;
    size_t                live_nodes = 0;
    size_t                stale_nodes = 0;
    uint64_t              tesseract_generation = 0;
    /* Lazy index state: OK:lattice-indexed once a bounded sync published an
     * epoch, otherwise the typed NODATA reason (never a bare zero). */
    std::string           lattice_state = "NODATA:lattice-not-indexed:not-requested";
    size_t                lattice_files = 0;
    double                lattice_sync_ms = 0.0;
    /* v3 catalog resolution: OK:<authority> when found, NODATA:<reason> when
     * the server advertises only the canonical table. */
    std::string           catalog_state;
    std::string           catalog_path;
    size_t                catalog_tools = 0;
};

std::string build_status_json(const StatusInputs& in) {
    const std::optional<RingFrameView> frame =
        in.ring != nullptr ? in.ring->latest() : std::nullopt;
    const std::string rstate =
        in.ring != nullptr ? ring_state(*in.ring, frame) : std::string("NODATA:ring-absent");

    LedgerRead ledger;
    if (in.ledger != nullptr) {
        ledger = read_ledger_status(*in.ledger);
    } else {
        ledger.state = "NODATA:control-ledger-absent";
    }
    const std::string& lstate = ledger.state;

    /* The v2 layout encodes "not measured" as UINT32_MAX / UINT64_MAX. A
     * sentinel is NODATA with a field-specific reason, never a printed value. */
    const auto ring_u32 = [&](const std::optional<uint32_t>& v, const char* reason,
                              const char* sentinel_reason) {
        if (!v.has_value()) return nodata_field(reason);
        if (!cyber_telemetry_u32_measured(*v)) return nodata_field(sentinel_reason);
        return field_json(rstate, std::to_string(*v), "spsc-ring");
    };
    const auto ring_u64 = [&](const std::optional<uint64_t>& v, const char* reason,
                              const char* sentinel_reason) {
        if (!v.has_value()) return nodata_field(reason);
        if (!cyber_telemetry_u64_measured(*v)) return nodata_field(sentinel_reason);
        return field_json(rstate, std::to_string(*v), "spsc-ring");
    };

    std::string lamport;
    if (frame.has_value()) {
        lamport = field_json(rstate, std::to_string(frame->lamport_seq), "spsc-ring");
    } else if (ledger.max_event_seq > 0) {
        lamport = field_json(lstate, std::to_string(ledger.max_event_seq), "control-db");
    } else {
        lamport = nodata_field("no-ring-frame-and-no-ledger-seq", "none");
    }

    std::string fields = "{\"lamport_seq\":" + lamport;
    fields += ",\"phase_id\":" + ring_u32(frame ? frame->phase_id : std::nullopt,
                                          "abi-v1-no-phase-id", "phase-id-sentinel");
    fields += ",\"rss_mib\":" + ring_u32(frame ? frame->rss_mib : std::nullopt,
                                        "abi-v1-no-rss-mib", "rss-mib-sentinel");
    fields += ",\"vram_used_mib\":" + ring_u32(frame ? frame->vram_used_mib : std::nullopt,
                                              "abi-v1-no-vram-used-mib",
                                              "vram-used-mib-sentinel");
    fields += ",\"gpu_temp_deci_c\":" +
              ring_u32(frame ? frame->gpu_temp_deci_c : std::nullopt,
                       "abi-v1-no-gpu-temp-deci-c", "gpu-temp-deci-c-sentinel");
    fields += ",\"tokens_per_sec_x10\":" +
              ring_u32(frame ? frame->tokens_per_sec_x10 : std::nullopt,
                       "abi-v1-no-tokens-per-sec-x10", "tokens-per-sec-x10-sentinel");
    fields += ",\"energy_uj_delta\":" +
              ring_u64(frame ? frame->energy_uj_delta : std::nullopt,
                       "abi-v1-no-energy-uj-delta", "energy-uj-delta-sentinel");
    fields += ",\"heap_alloc_count\":" +
              ring_u64(frame ? frame->heap_alloc_count : std::nullopt,
                       "abi-v1-no-heap-alloc-count", "heap-alloc-count-sentinel");
    fields += "}";

    const uint64_t now = cyber::core::now_ns();
    std::string ring_obj = "{\"path\":" + jstr(in.ring != nullptr ? in.ring->path() : in.ring_path) +
                          ",\"attached\":" + jbool(in.ring != nullptr && in.ring->attached()) +
                          ",\"state\":" + jstr(rstate);
    if (in.ring != nullptr && in.ring->attached()) {
        ring_obj += ",\"head\":" + std::to_string(in.ring->head()) +
                    ",\"tail\":" + std::to_string(in.ring->tail()) +
                    ",\"depth\":" + std::to_string(in.ring->depth());
    }
    if (frame.has_value()) {
        const bool ts_ok = frame->ts_ns != 0 && now >= frame->ts_ns;
        ring_obj += ",\"latest\":{\"lamport_seq\":" + std::to_string(frame->lamport_seq) +
                    ",\"ts_ns\":" + std::to_string(frame->ts_ns) +
                    ",\"event_kind\":" + std::to_string(frame->event_kind) +
                    ",\"age_ms\":" +
                    (ts_ok ? std::to_string((now - frame->ts_ns) / 1000000ull)
                           : std::string("null")) +
                    ",\"crc_checked\":" + jbool(frame->crc_checked) +
                    ",\"crc_valid\":" + jbool(frame->crc_valid) + "}";
    } else {
        ring_obj += ",\"latest\":null";
    }
    ring_obj += "}";

    std::string ledger_obj =
        "{\"path\":" + jstr(in.ledger != nullptr ? in.ledger->db_path() : in.ledger_path) +
        ",\"role\":\"daemon-observation\",\"present\":" + jbool(ledger.present) +
        ",\"state\":" + jstr(lstate) +
        ",\"lamport_seq\":" +
        (ledger.opened ? std::to_string(ledger.max_event_seq) : std::string("null")) +
        ",\"event_count\":" +
        (ledger.opened ? std::to_string(ledger.event_count) : std::string("null")) +
        ",\"daemon_state_updated_ns\":" +
        (ledger.newest_state_ns > 0 ? std::to_string(ledger.newest_state_ns)
                                   : std::string("null")) +
        ",\"daemon_state_age_ms\":" +
        ((ledger.newest_state_ns > 0 && now >= ledger.newest_state_ns)
             ? std::to_string((now - ledger.newest_state_ns) / 1000000ull)
             : std::string("null")) +
        ",\"error\":" + jstr(ledger.error) + ",\"daemon_state\":[";
    for (size_t i = 0; i < ledger.state_rows.size(); ++i) {
        if (i > 0) ledger_obj += ",";
        ledger_obj += "{\"key\":" + jstr(ledger.state_rows[i][0]) +
                      ",\"value\":" + jstr(ledger.state_rows[i][1]) +
                      ",\"updated_ns\":" + jstr(ledger.state_rows[i][2]) + "}";
    }
    ledger_obj += "]}";

    const std::string proc_obj =
        "{\"rss_mib\":" + std::to_string(cyber::core::get_process_rss_mib()) +
        ",\"state\":\"LIVE\",\"source\":\"proc-self\",\"kg_epoch\":" +
        std::to_string(in.kg_epoch) + ",\"live_nodes\":" + std::to_string(in.live_nodes) +
        ",\"stale_nodes\":" + std::to_string(in.stale_nodes) +
        ",\"tesseract_generation\":" + std::to_string(in.tesseract_generation) +
        ",\"lattice_index\":{\"state\":" + jstr(in.lattice_state) +
        ",\"files\":" + std::to_string(in.lattice_files) +
        ",\"sync_ms\":" + std::to_string(in.lattice_sync_ms) + "}}";

    const bool r_ok = rstate.rfind("LIVE", 0) == 0;
    const bool l_ok = lstate.rfind("LIVE", 0) == 0;
    const bool r_stale = rstate.rfind("STALE", 0) == 0;
    const bool l_stale = lstate.rfind("STALE", 0) == 0;
    std::string chip;
    if (r_ok && l_ok) {
        chip = "LIVE ring+ledger";
    } else if (r_ok) {
        chip = "LIVE ring";
    } else if (l_ok) {
        chip = "LIVE ledger";
    } else if (r_stale || l_stale) {
        chip = "STALE ring+ledger";
    } else {
        chip = "NODATA:no-observation-source";
    }
    const std::string verdict =
        chip.rfind("NODATA", 0) == 0 ? chip : std::string("OK:mcp-status");

    std::ostringstream abi_hex;
    abi_hex << "0x" << std::hex << cyber_abi_version();

    return "{\"verdict\":" + jstr(verdict) + ",\"mode\":\"READ_ONLY\",\"source_chip\":" +
           jstr(chip) + ",\"client_id\":" + jstr(in.client_id) +
           ",\"abi\":" + jstr(abi_hex.str()) +
           ",\"ring\":" + ring_obj + ",\"control_db\":" + ledger_obj +
           ",\"fields\":" + fields + ",\"mcp_process\":" + proc_obj +
           ",\"catalog\":{\"state\":" + jstr(in.catalog_state) +
           ",\"path\":" + jstr(in.catalog_path) +
           ",\"tools\":" + std::to_string(in.catalog_tools) + "}}";
}

bool is_signed_only_tool(std::string_view name) {
    return name == "harness_dispatch_to_local_harness" ||
           name == "harness_cognitive_evolve";
}

bool is_inspection_tool(std::string_view name) {
    static constexpr std::string_view kTools[] = {
        "harness_v3_telemetry",             "harness_native_session_telemetry",
        "harness_logs_tail",                "harness_rd_flow_status",
        "harness_cognitive_status",         "harness_kg_query",
        "harness_kg_gap_plan",              "harness_architecture_blueprint",
        "harness_multihop_query",           "harness_reasoning_query",
        "harness_l1_nodata",                "harness_guard_sandbox",
        "harness_guard_fleet_bars",         "harness_guard_chaos",
        "harness_guard_wal",                "harness_guard_rss",
        "harness_guard_regex_kg",           "harness_phase_dag_get",
        "harness_axiomatic_design",         "harness_failure_analytics",
        "harness_gnn_salience",             "harness_mcts_plan",
        /* Memory surface.  These names are dispatched below; advertising them
         * in tools/list also requires the canonical table in
         * src/core/capability.cpp to list them. */
        "harness_memory_ingest",            "harness_memory_stats",
        "harness_memory_query",             "harness_research_phase",
        /* Federation / bridge surface (TOL-08).  These are dispatched here;
         * advertising them in tools/list still requires the canonical table in
         * src/core/capability.cpp to list them. */
        "harness_rdf_query",
        "harness_inbox_ask",                "harness_inbox_pending",
        "harness_inbox_answer",             "harness_inbox_poll",
        "harness_inbox_get",                "harness_inbox_expire",
        "harness_inbox_receipt",
        "harness_upgrade_status",           "harness_project_list",
        /* Federation isolation introspection: per-client scope identity,
         * protocol negotiation record and exchange counters. */
        "harness_client_state",
        /* Plan 31 v3 catalog (config/mcp_tools.v3.json, Appendix I.2). */
        "harness_fleet_list",               "harness_iso_profile",
        "harness_frontier_arena",           "harness_uscwm_query",
        "harness_ast_crdt_check",           "harness_shadow_canary",
        "harness_immune_audit",             "harness_attest_verify",
        "harness_plan_audit",
        /* Plan 32-38 introspection surface. */
        "harness_sheaf_report",             "harness_governor_status",
        "harness_provider_matrix",          "harness_mathlab_canary",
        /* Plan 32-39 live MCP tool surface (20 tools). */
        "harness_bridge_status",            "harness_bridge_calibrate",
        "harness_bridge_certify",           "harness_bridge_verify_writeback",
        "harness_bridge_verify",            "harness_bridge_infer",
        "harness_workflow_run",             "harness_forage_preview",
        "harness_belief_query",             "harness_observation_fetch",
        "harness_energy_verify",            "harness_clause_repair",
        "harness_sheaf_gate",               "harness_temper_solve",
        "harness_experiment_validate",      "harness_route_explain",
        "harness_mathlab_trial",            "harness_validate_status",
        "harness_runtime_tune",             "harness_reason_query",
        "harness_recursive_decompose",
        /* E19 workspace secret scan + indexer dispatch surface. */
        "harness_workspace_secret_report",
        "harness_workspace_dispatch_receipt",
        /* Plan 20 §5 concept-isomorphism miner (proposal-only, advisory). */
        "harness_concept_miner",
        /* Plan 39 GitHarness Turn/Hypothesis DAG surface (CLI loop dag parity). */
        "harness_dag_status",               "harness_dag_verify",
        "harness_dag_append",
    };
    for (const auto t : kTools) {
        if (name == t) return true;
    }
    return false;
}

/* Direct handlers run in the tools/call chain. The mapping is an enum so the
 * switch in main() is exhaustive: adding a kind without a handler is a
 * -Wswitch error under -Werror, and adding a name without a kind makes the
 * advertised-vs-dispatch check fail. */
enum class DirectKind {
    Status, Tesseract, HpcAudit, MinimaxGan, Chat,
    Sabotage, Gan72, Gsn, Ratchets, KgUnwired
};

std::optional<DirectKind> direct_kind_for(std::string_view name) {
    if (name == "harness_status" || name == "harness_live_inspect" ||
        name == "harness_live_monitor") return DirectKind::Status;
    if (name == "harness_tesseract_status") return DirectKind::Tesseract;
    if (name == "harness_hpc_audit") return DirectKind::HpcAudit;
    if (name == "harness_minimax_gan") return DirectKind::MinimaxGan;
    if (name == "harness_chat") return DirectKind::Chat;
    if (name == "harness_sabotage_audit") return DirectKind::Sabotage;
    if (name == "harness_guard_gan_72") return DirectKind::Gan72;
    if (name == "harness_guard_gsn_case") return DirectKind::Gsn;
    if (name == "harness_guard_ratchets") return DirectKind::Ratchets;
    if (name == "harness_kg_unwired") return DirectKind::KgUnwired;
    return std::nullopt;
}

bool is_direct_tool(std::string_view name) { return direct_kind_for(name).has_value(); }

enum class ToolRoute { ControlPlan, SignedOnly, Inspection, Direct, NoData };

ToolRoute route_for(std::string_view name) {
    if (is_control_plan_tool(name)) return ToolRoute::ControlPlan;
    if (is_signed_only_tool(name)) return ToolRoute::SignedOnly;
    if (is_inspection_tool(name)) return ToolRoute::Inspection;
    if (is_direct_tool(name)) return ToolRoute::Direct;
    return ToolRoute::NoData;
}

/* True iff the tools/call chain has a branch that can handle `name`.
 * Used by the conformance test; the production path switches on route_for. */
[[maybe_unused]] bool has_dispatch_branch(std::string_view name) {
    return route_for(name) != ToolRoute::NoData;
}

int query_rows_text(sqlite3* db, const std::string& sql, int ncols,
                    std::vector<std::vector<std::string>>& rows, std::string& err,
                    size_t max_rows = 64) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* st = nullptr;
    int rc = api.prepare_v2(db, sql.c_str(), static_cast<int>(sql.size()), &st, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return rc;
    }
    while ((rc = api.step(st)) == SQLITE_ROW) {
        if (rows.size() >= max_rows) break;
        std::vector<std::string> row;
        row.reserve(static_cast<size_t>(ncols));
        for (int c = 0; c < ncols; ++c) {
            const unsigned char* t = api.column_text(st, c);
            const int n = api.column_bytes(st, c);
            row.emplace_back(t ? reinterpret_cast<const char*>(t) : "",
                             t ? static_cast<size_t>(n) : 0u);
        }
        rows.push_back(std::move(row));
    }
    api.finalize(st);
    if (rc == SQLITE_ROW || rc == SQLITE_DONE) return SQLITE_OK;
    err = api.errmsg(db);
    return rc;
}

bool read_text_file(const std::string& path, std::string& out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = oss.str();
    return true;
}

/* Directory holding this executable, mirroring cyber_cli's self_exe_dir(). */
std::string executable_directory() {
    std::error_code ec;
    const std::filesystem::path self = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec) return {};
    return self.parent_path().string();
}

bool catalog_file_present(const std::filesystem::path& dir) {
    std::error_code ec;
    return std::filesystem::is_regular_file(dir / "config" / "mcp_tools.v3.json", ec) && !ec;
}

/* Nearest ancestor of `dir` that owns config/mcp_tools.v3.json, or "". */
std::string walk_to_catalog(std::filesystem::path dir) {
    for (;;) {
        if (catalog_file_present(dir)) return dir.string();
        const std::filesystem::path parent = dir.parent_path();
        if (parent.empty() || parent == dir) break;
        dir = parent;
    }
    return {};
}

/* Where the v3 catalog lives and how that location was decided.
 *
 * The catalog is a harness asset: config/mcp_tools.v3.json belongs to the
 * harness root, never to whatever directory the server happened to be started
 * in. An explicit --repo is authority. Otherwise resolve exactly the way the
 * CLI's find_harness_config() does: walk up from the working directory (a
 * checkout or any subdirectory of one), then from the executable's directory
 * (an installed binary started from an unrelated cwd). The cwd stays the
 * last-resort relative base for every other path, but a catalog that cannot be
 * found is reported as NODATA in `state` instead of silently shrinking the
 * advertised tool surface. */
struct CatalogLocation {
    std::string root;   /* harness root that owns the catalog */
    std::string path;   /* <root>/config/mcp_tools.v3.json, empty when unresolved */
    std::string state;  /* OK:<authority> | NODATA:<reason> */
};

CatalogLocation resolve_catalog_location(const std::string& repo_root, bool repo_explicit) {
    CatalogLocation out;
    if (repo_explicit) {
        out.root = repo_root;
        out.path = (std::filesystem::path(repo_root) / "config" / "mcp_tools.v3.json").string();
        std::error_code ec;
        out.state = (std::filesystem::is_regular_file(out.path, ec) && !ec)
                        ? "OK:explicit-repo"
                        : "NODATA:catalog-absent-at-explicit-repo";
        return out;
    }
    /* $CYBER_HARNESS_ROOT is the documented harness-root override (the test
     * support header and operator scripts use it); it is authoritative too. */
    const char* env_root = std::getenv("CYBER_HARNESS_ROOT");
    if (env_root != nullptr && env_root[0] != '\0') {
        out.root = env_root;
        out.path = (std::filesystem::path(env_root) / "config" / "mcp_tools.v3.json").string();
        std::error_code ec;
        out.state = (std::filesystem::is_regular_file(out.path, ec) && !ec)
                        ? "OK:env-harness-root"
                        : "NODATA:catalog-absent-at-env-harness-root";
        return out;
    }
    std::error_code ec;
    std::filesystem::path cwd = std::filesystem::current_path(ec);
    if (ec) cwd = std::filesystem::path(".");
    if (const std::string root = walk_to_catalog(cwd); !root.empty()) {
        out.root = root;
        out.path = (std::filesystem::path(root) / "config" / "mcp_tools.v3.json").string();
        out.state = "OK:cwd-ancestor";
        return out;
    }
    const std::string exe_dir = executable_directory();
    if (!exe_dir.empty()) {
        if (const std::string root = walk_to_catalog(exe_dir); !root.empty()) {
            out.root = root;
            out.path = (std::filesystem::path(root) / "config" / "mcp_tools.v3.json").string();
            out.state = "OK:executable-ancestor";
            return out;
        }
    }
    out.root = repo_root;
    out.state = "NODATA:catalog-not-found";
    return out;
}

/* The v3 catalog's top-level `tools` array entries, one compact JSON object
 * per element. `error` is empty only when the array was read and parsed. */
struct CatalogEntries {
    std::vector<std::string> tools;
    std::string             error;
};

CatalogEntries load_plan31_tool_catalog(const std::string& catalog_path) {
    CatalogEntries out;
    if (catalog_path.empty()) {
        out.error = "catalog-path-unresolved";
        return out;
    }
    std::string text;
    if (!read_text_file(catalog_path, text)) {
        out.error = "catalog-unreadable";
        return out;
    }
    std::string tools;
    if (find_top_level_member(text, "tools", tools) != FieldLookup::Found) {
        out.error = "catalog-malformed:no-tools-member";
        return out;
    }
    size_t i = 0;
    skip_ws(tools, i);
    if (i >= tools.size() || tools[i] != '[') {
        out.error = "catalog-malformed:tools-not-array";
        return out;
    }
    ++i;
    for (;;) {
        skip_ws(tools, i);
        if (i >= tools.size()) {
            out.error = "catalog-malformed:unterminated-tools-array";
            break;
        }
        if (tools[i] == ']') return out;
        if (tools[i] != '{') {
            out.error = "catalog-malformed:tool-entry-not-object";
            break;
        }
        const size_t start = i;
        int  depth  = 0;
        bool in_string = false;
        bool escaped   = false;
        for (; i < tools.size(); ++i) {
            const char c = tools[i];
            if (in_string) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    in_string = false;
                }
            } else if (c == '"') {
                in_string = true;
            } else if (c == '{' || c == '[') {
                ++depth;
            } else if (c == '}' || c == ']') {
                if (--depth == 0) {
                    ++i;
                    break;
                }
            }
        }
        /* One JSON-RPC message per line: collapse the catalog's pretty-printed
         * whitespace (outside strings) so an entry never injects a newline
         * into the line-delimited response. */
        std::string compact;
        compact.reserve(i - start);
        in_string = false;
        escaped   = false;
        for (const char c : tools.substr(start, i - start)) {
            if (in_string) {
                compact.push_back(c);
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    in_string = false;
                }
            } else if (c == '"') {
                in_string = true;
                compact.push_back(c);
            } else if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
                compact.push_back(c);
            }
        }
        out.tools.push_back(std::move(compact));
        skip_ws(tools, i);
        if (i < tools.size() && tools[i] == ',') {
            ++i;
            continue;
        }
        if (i < tools.size() && tools[i] == ']') return out;
        out.error = "catalog-malformed:tool-entry-separator";
        break;
    }
    out.tools.clear();
    return out;
}

/* ------------------------------------------------- federation helpers --- */

/* Bounded parse of _meta.authority_proof into the typed proof the registry
 * verifies. Any structural defect returns false and the caller refuses with a
 * typed receipt; nothing is defaulted to a permissive value. */
bool parse_authority_proof(const cyber::json::Value& value,
                           cyber::mcp_federation::AuthorityProof& proof) {
    using cyber::mcp_federation::Role;
    if (value.kind != cyber::json::Value::Kind::Object) return false;
    constexpr size_t kMaxField = 4096;
    constexpr size_t kMaxPayload = 64 * 1024;
    const auto bounded = [](const std::string& s, size_t max) { return s.size() <= max; };

    std::string role_text;
    if (!cyber::json::read_string(value, "session", &proof.session) ||
        proof.session.empty() || !bounded(proof.session, kMaxField)) {
        return false;
    }
    if (!cyber::json::read_string(value, "role", &role_text)) return false;
    bool role_ok = false;
    proof.role = cyber::mcp_federation::parse_role(role_text, &role_ok);
    if (!role_ok || proof.role == Role::None) return false;
    if (!cyber::json::read_string(value, "authority", &proof.authority) ||
        proof.authority.empty() || !bounded(proof.authority, kMaxField)) {
        return false;
    }
    const auto read_u64 = [&](const char* key, uint64_t& out) {
        std::int64_t v = 0;
        if (!cyber::json::read_int64(value, key, &v) || v < 0) return false;
        out = static_cast<uint64_t>(v);
        return true;
    };
    if (!read_u64("epoch", proof.epoch) || !read_u64("nonce", proof.nonce) ||
        !read_u64("issued_ns", proof.issued_ns) || !read_u64("expires_ns", proof.expires_ns)) {
        return false;
    }
    if (!cyber::json::read_string(value, "peer_identity_sha256",
                                  &proof.peer_identity_sha256) &&
        value.find("peer_identity_sha256") != nullptr) {
        return false;
    }
    if (!bounded(proof.peer_identity_sha256, kMaxField)) return false;

    const cyber::json::Value* envelope = value.find("envelope");
    if (envelope == nullptr || envelope->kind != cyber::json::Value::Kind::Object) return false;
    if (!cyber::json::read_string(*envelope, "key_id", &proof.envelope.key_id) ||
        !bounded(proof.envelope.key_id, kMaxField)) {
        return false;
    }
    if (!cyber::json::read_string(*envelope, "hw_fingerprint",
                                  &proof.envelope.hw_fingerprint) ||
        !bounded(proof.envelope.hw_fingerprint, kMaxField)) {
        return false;
    }
    std::int64_t seq = 0;
    if (!cyber::json::read_int64(*envelope, "lamport_seq", &seq) || seq < 0) return false;
    proof.envelope.lamport_seq = static_cast<uint64_t>(seq);
    if (!cyber::json::read_string(*envelope, "canonical_payload",
                                  &proof.envelope.canonical_payload) ||
        proof.envelope.canonical_payload.empty() ||
        !bounded(proof.envelope.canonical_payload, kMaxPayload)) {
        return false;
    }
    if (!cyber::json::read_string(*envelope, "hmac_sha256_hex",
                                  &proof.envelope.hmac_sha256_hex) ||
        proof.envelope.hmac_sha256_hex.size() != 64) {
        return false;
    }
    return true;
}

std::string inbox_question_json(const cyber::inbox::Question& q,
                                const cyber::inbox::OperatorInbox& inbox) {
    return "{\"id\":" + jstr(q.id) + ",\"text\":" + jstr(q.text) +
           ",\"context\":" + jstr(q.context) + ",\"project\":" + jstr(q.project) +
           ",\"priority\":" + std::to_string(q.priority) +
           ",\"asked_ns\":" + std::to_string(q.asked_ns) +
           ",\"answer\":" + jstr(q.answer) +
           ",\"answered_ns\":" + std::to_string(q.answered_ns) +
           ",\"state\":" + jstr(inbox.state_of(q.id)) + "}";
}

ToolExecResult execute_inbox_tool_impl(std::string_view tool, const JsonArgs& args,
                                       McpReadContext& ctx) {
    if (ctx.client == nullptr) return read_nodata("client-scope-absent");
    ClientScope& scope = *ctx.client;
    const std::string path = client_path(scope, args.get("db"), "operator_inbox.db");

    auto& slot = scope.inboxes[path];
    if (!slot) slot = std::make_unique<cyber::inbox::OperatorInbox>(path);
    if (!slot->is_open()) return read_nodata("inbox-unavailable:" + bounded_str(path, 120));
    cyber::inbox::OperatorInbox& inbox = *slot;

    if (tool == "harness_inbox_ask") {
        const std::string text = args.get("text", args.get("question"));
        if (text.empty()) return tool_fail(-32602, "Invalid params: text is required");
        const std::string project = args.get("project", scope.id);
        const int priority = static_cast<int>(
            std::clamp<double>(args.get_number("priority", 0.0), -1000000.0, 1000000.0));
        const cyber::inbox::AskResult r =
            inbox.ask(text, args.get("context"), project, priority);
        return read_ok("{\"verdict\":\"OK:inbox-ask\",\"created\":" +
                       jbool(r.created) + ",\"question\":" +
                       inbox_question_json(r.question, inbox) + "}");
    }

    if (tool == "harness_inbox_pending") {
        /* Never unbounded: the caller's limit is honoured up to a hard cap and
         * an over-cap result is reported with truncated:true. */
        const long long requested = args.has_number("limit")
                                        ? static_cast<long long>(args.get_number("limit"))
                                        : 0;
        if (requested < 0) return tool_fail(-32602, "Invalid params: limit must be non-negative");
        const size_t cap = row_cap_from_env("CYBER_MCP_INBOX_PENDING_CAP",
                                            kDefaultInboxPendingRowCap);
        const size_t effective =
            requested > 0 ? std::min<size_t>(static_cast<size_t>(requested), cap) : cap;
        auto rows = inbox.pending(effective + 1);
        const bool truncated = rows.size() > effective;
        if (truncated) rows.resize(effective);
        std::string out = "{\"verdict\":\"OK:inbox-pending\",\"count\":" +
                          std::to_string(rows.size()) +
                          ",\"limit\":" + std::to_string(effective) +
                          ",\"truncated\":" + jbool(truncated) + ",\"questions\":[";
        for (size_t i = 0; i < rows.size(); ++i) {
            if (i > 0) out += ",";
            out += inbox_question_json(rows[i], inbox);
        }
        out += "]}";
        return read_ok(out);
    }

    if (tool == "harness_inbox_poll") {
        auto& cursor = scope.inbox_cursors[path];
        const auto next = inbox.poll(cursor);
        if (!next.has_value()) {
            return read_ok("{\"verdict\":\"OK:inbox-poll\",\"question\":null}");
        }
        return read_ok("{\"verdict\":\"OK:inbox-poll\",\"question\":" +
                       inbox_question_json(*next, inbox) + "}");
    }

    if (tool == "harness_inbox_answer") {
        const std::string id = args.get("id", args.get("question_id"));
        const std::string answer = args.get("answer", args.get("text"));
        if (id.empty()) return tool_fail(-32602, "Invalid params: id is required");
        if (answer.empty()) return tool_fail(-32602, "Invalid params: answer is required");
        const bool decompose = args.raw.find("decompose") != args.raw.end() &&
                               args.raw.at("decompose") == "true";
        if (decompose) {
            const auto children = inbox.decompose_answer(id, answer);
            std::string out = "{\"verdict\":\"OK:inbox-answer\",\"children\":[";
            for (size_t i = 0; i < children.size(); ++i) {
                if (i > 0) out += ",";
                out += inbox_question_json(children[i], inbox);
            }
            out += "],\"state\":" + jstr(inbox.state_of(id)) + "}";
            return read_ok(out);
        }
        if (!inbox.answer(id, answer)) return read_nodata("inbox-question-not-open:" + id);
        const auto q = inbox.get(id);
        return read_ok("{\"verdict\":\"OK:inbox-answer\",\"state\":" +
                       jstr(inbox.state_of(id)) + ",\"question\":" +
                       (q ? inbox_question_json(*q, inbox) : std::string("null")) + "}");
    }

    if (tool == "harness_inbox_get") {
        const std::string id = args.get("id", args.get("question_id"));
        if (id.empty()) return tool_fail(-32602, "Invalid params: id is required");
        const auto q = inbox.get(id);
        if (!q) return read_nodata("inbox-question-absent:" + id);
        return read_ok("{\"verdict\":\"OK:inbox-get\",\"question\":" +
                       inbox_question_json(*q, inbox) + "}");
    }

    if (tool == "harness_inbox_expire") {
        const std::string id = args.get("id", args.get("question_id"));
        if (id.empty()) return tool_fail(-32602, "Invalid params: id is required");
        const auto reason = cyber::inbox::parse_expire_reason(args.get("reason", "stale"));
        if (!reason) return tool_fail(-32602, "Invalid params: reason must be superseded|stale|cancelled");
        if (!inbox.expire(id, *reason, args.get("detail"))) {
            return read_nodata("inbox-question-not-open:" + id);
        }
        return read_ok("{\"verdict\":\"OK:inbox-expire\",\"id\":" + jstr(id) +
                       ",\"reason\":" + jstr(inbox.expiry_reason(id)) + "}");
    }

    if (tool == "harness_inbox_receipt") {
        return read_ok("{\"verdict\":\"OK:inbox-receipt\",\"receipt_sha256\":" +
                       jstr(inbox.canonical_receipt()) +
                       ",\"count\":" + std::to_string(inbox.count()) + "}");
    }

    return tool_fail(-32601, "Tool not found: " + std::string(tool));
}

ToolExecResult execute_inbox_tool(std::string_view tool, const JsonArgs& args,
                                  McpReadContext& ctx) {
    try {
        return execute_inbox_tool_impl(tool, args, ctx);
    } catch (const std::exception& e) {
        return read_nodata("inbox-error:" + bounded_str(e.what(), 120));
    }
}

ToolExecResult execute_upgrade_status(const JsonArgs& args, McpReadContext& ctx) {
    std::string dir = args.get("dir", ctx.repo_root + "/.cyber/upgrade");
    const std::filesystem::path p(dir);
    if (p.is_relative()) dir = (std::filesystem::path(ctx.repo_root) / p).string();
    const std::string state_path = (std::filesystem::path(dir) / "upgrade-state.txt").string();

    std::string text;
    if (!read_text_file(state_path, text)) return read_nodata("upgrade-state-absent");

    std::map<std::string, std::string> kv;
    std::vector<std::string> cycles;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty()) continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = line.substr(0, eq);
        const std::string val = line.substr(eq + 1);
        if (key == "cycle") {
            cycles.push_back(val);
        } else {
            kv[key] = val;
        }
    }

    auto get = [&](const char* key) { return kv.count(key) ? kv[key] : std::string(); };
    auto get_bool = [&](const char* key) {
        const std::string v = get(key);
        return v == "1" || v == "true";
    };

    std::string out = "{\"verdict\":\"OK:upgrade-status\",\"source\":" + jstr(state_path) +
                      ",\"mode\":\"READ_ONLY\",\"active_sha256\":" + jstr(get("active_sha")) +
                      ",\"lkg_sha256\":" + jstr(get("lkg_sha")) +
                      ",\"staged_sha256\":" + jstr(get("staged_sha")) +
                      ",\"pending_restart\":" + jbool(get_bool("pending_restart")) +
                      ",\"has_candidate\":" + jbool(get_bool("has_candidate")) +
                      ",\"cand_build_ok\":" + jbool(get_bool("cand_build_ok")) +
                      ",\"cand_abi_ok\":" + jbool(get_bool("cand_abi_ok")) +
                      ",\"cand_honeypots\":" + jstr(get("cand_honeypots")) +
                      ",\"cand_honeypot_fp\":" + jstr(get("cand_honeypot_fp")) +
                      ",\"canary_timeout_ms\":" + jstr(get("canary_timeout_ms")) +
                      ",\"cycles\":[";
    for (size_t i = 0; i < cycles.size(); ++i) {
        if (i > 0) out += ",";
        out += jstr(cycles[i]);
    }
    out += "],\"cycle_count\":" + std::to_string(cycles.size()) + "}";
    return read_ok(out);
}

ToolExecResult execute_project_list(const JsonArgs& args, McpReadContext& ctx) {
    std::string path = args.get("portfolio", args.get("db", ctx.repo_root + "/.cyber/portfolio.db"));
    const std::filesystem::path p(path);
    if (p.is_relative()) path = (std::filesystem::path(ctx.repo_root) / p).string();

    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) return read_nodata("portfolio-absent");

    std::vector<std::vector<std::string>> rows;
    std::string err;
    try {
        cyber::storage::ReadOnlyConnection rd(path);
        const int rc = query_rows_text(
            rd.raw(),
            "SELECT project_id, repo_root, state, priority_rank, cycles_used,"
            " cycles_sealed, sla_deadline_ns, depends_on_id"
            " FROM portfolio_projects ORDER BY priority_rank, project_id",
            8, rows, err, 256);
        if (rc != SQLITE_OK) return read_nodata("portfolio-schema-absent");
    } catch (const std::exception& e) {
        return read_nodata("portfolio-open-failed:" + bounded_str(e.what(), 120));
    }

    /* In-memory registry view: the current repo is one isolated project
     * context. ledger_dir is empty, so opening it writes nothing. */
    std::string registry_ids;
    {
        cyber::project::ProjectRegistry registry;
        cyber::project::ProjectContext pc;
        pc.id    = "mcp-current";
        pc.root  = ctx.repo_root;
        pc.roots = {ctx.repo_root};
        pc.rights = "owned";
        std::string rerr;
        if (registry.open(std::move(pc), &rerr)) {
            for (const auto& id : registry.list()) {
                if (!registry_ids.empty()) registry_ids += ",";
                registry_ids += jstr(id);
            }
        }
    }

    std::string out = "{\"verdict\":\"OK:project-list\",\"source\":" + jstr(path) +
                      ",\"mode\":\"READ_ONLY\",\"registry\":[" + registry_ids +
                      "],\"projects\":[";
    for (size_t i = 0; i < rows.size(); ++i) {
        if (i > 0) out += ",";
        out += "{\"project_id\":" + jstr(rows[i][0]) +
               ",\"repo_root\":" + jstr(rows[i][1]) +
               ",\"state\":" + jstr(rows[i][2]) +
               ",\"priority_rank\":" + rows[i][3] +
               ",\"cycles_used\":" + rows[i][4] +
               ",\"cycles_sealed\":" + rows[i][5] +
               ",\"sla_deadline_ns\":" + rows[i][6] +
               ",\"depends_on_id\":" + jstr(rows[i][7]) + "}";
    }
    out += "],\"count\":" + std::to_string(rows.size()) + "}";
    return read_ok(out);
}

/* =========================================================================
 * Plan 31 v3 introspection tools (config/mcp_tools.v3.json, Appendix I.2).
 *
 * Every argument is parsed and validated against its strict schema
 * (additionalProperties=false): an unknown key, a wrong JSON type or an
 * out-of-range value is -32602 and no argument is silently ignored. Every
 * string argument is screened by the U08 InstructionGuard before it is used,
 * and a quarantined instruction span is refused. Each handler is read-only and
 * backed by the real library module; where that module has no state or data in
 * this process the answer is typed NODATA:<reason>, never a fabricated value.
 * ========================================================================= */

bool is_plan31_tool(std::string_view name) {
    static constexpr std::string_view kNames[] = {
        "harness_fleet_list",   "harness_iso_profile",  "harness_frontier_arena",
        "harness_uscwm_query",  "harness_ast_crdt_check", "harness_shadow_canary",
        "harness_immune_audit", "harness_attest_verify",
        "harness_plan_audit",
        "harness_sheaf_report", "harness_governor_status",
        "harness_provider_matrix", "harness_mathlab_canary",
        /* Plan 32-39 live MCP tool surface (20 tools). */
        "harness_bridge_status", "harness_bridge_calibrate",
        "harness_bridge_certify", "harness_bridge_verify_writeback",
        "harness_bridge_verify", "harness_bridge_infer",
        "harness_workflow_run", "harness_forage_preview",
        "harness_belief_query", "harness_observation_fetch",
        "harness_energy_verify", "harness_clause_repair",
        "harness_sheaf_gate", "harness_temper_solve",
        "harness_experiment_validate", "harness_route_explain",
        "harness_mathlab_trial", "harness_validate_status",
        "harness_runtime_tune",
        "harness_reason_query", "harness_recursive_decompose",
        /* Plan 20 §5 concept-isomorphism miner (proposal-only, advisory). */
        "harness_concept_miner",
        /* Plan 39 GitHarness Turn/Hypothesis DAG surface (CLI loop dag parity). */
        "harness_dag_status", "harness_dag_verify", "harness_dag_append",
    };
    for (const std::string_view n : kNames) {
        if (name == n) return true;
    }
    return false;
}

/* additionalProperties=false: every supplied key must be declared. */
bool args_have_only(const JsonArgs& args, std::initializer_list<std::string_view> allowed,
                    std::string& err) {
    for (const auto& entry : args.raw) {
        bool known = false;
        for (const std::string_view name : allowed) {
            if (entry.first == name) {
                known = true;
                break;
            }
        }
        if (!known) {
            err = "Invalid params: unknown argument '" + entry.first + "'";
            return false;
        }
    }
    return true;
}

/* U08 airlock on one string argument. Instruction-like content from a tool
 * caller is DATA; a BiDi/zero-width hazard or a paraphrased override attempt is
 * refused and the raw text is never used as a query, path, prompt or seed.
 * `screen_external_text` is the single airlock authority (structure-based, not
 * literal-substring matching), so ordinary technical prose passes. */
bool guard_string_arg(const std::string& value, std::string_view name, std::string& err) {
    const cyber::fortress::AirlockVerdict screened = cyber::fortress::screen_external_text(
        cyber::fortress::TrustOrigin::McpToolOutput, value);
    if (screened.quarantined) {
        err = "U08:quarantined:" + screened.reason + ":" + std::string(name);
        return false;
    }
    return true;
}

bool string_arg(const JsonArgs& args, std::string_view key, std::string& out, bool required,
                std::string& err, size_t min_len = 0, size_t max_len = std::string::npos) {
    if (!args.has(key)) {
        if (required) {
            err = "Invalid params: " + std::string(key) + " is required";
            return false;
        }
        return true;
    }
    const auto it = args.strings.find(std::string(key));
    if (it == args.strings.end()) {
        err = "Invalid params: " + std::string(key) + " must be a string";
        return false;
    }
    const std::string& value = it->second;
    if (value.size() < min_len || value.size() > max_len) {
        err = "Invalid params: " + std::string(key) + " length out of range";
        return false;
    }
    if (!guard_string_arg(value, key, err)) return false;
    out = value;
    return true;
}

bool bool_arg(const JsonArgs& args, std::string_view key, bool& out, std::string& err) {
    if (!args.has(key)) return true;
    const std::string& raw = args.raw.at(std::string(key));
    if (raw == "true") {
        out = true;
        return true;
    }
    if (raw == "false") {
        out = false;
        return true;
    }
    err = "Invalid params: " + std::string(key) + " must be a boolean";
    return false;
}

bool integer_arg(const JsonArgs& args, std::string_view key, long long& out, long long min_value,
                 long long max_value, std::string& err) {
    if (!args.has(key)) return true;
    const std::string& raw = args.raw.at(std::string(key));
    long long value = 0;
    const auto parsed = std::from_chars(raw.data(), raw.data() + raw.size(), value);
    if (raw.empty() || parsed.ec != std::errc() ||
        parsed.ptr != raw.data() + raw.size()) {
        err = "Invalid params: " + std::string(key) + " must be an integer";
        return false;
    }
    if (value < min_value || value > max_value) {
        err = "Invalid params: " + std::string(key) + " out of range";
        return false;
    }
    out = value;
    return true;
}

bool number_arg(const JsonArgs& args, std::string_view key, double& out, double min_value,
                double max_value, std::string& err) {
    if (!args.has(key)) return true;
    const std::string& raw = args.raw.at(std::string(key));
    if (raw.empty()) {
        err = "Invalid params: " + std::string(key) + " must be a number";
        return false;
    }
    char* end_ptr = nullptr;
    const double value = std::strtod(raw.c_str(), &end_ptr);
    if (end_ptr != raw.c_str() + raw.size() || !std::isfinite(value)) {
        err = "Invalid params: " + std::string(key) + " must be a finite number";
        return false;
    }
    if (value < min_value || value > max_value) {
        err = "Invalid params: " + std::string(key) + " out of range";
        return false;
    }
    out = value;
    return true;
}

/* =========================================================================
 * ARGUMENT SCHEMA ENFORCEMENT (the dispatch boundary).
 *
 * One validator for every advertised tool: the schema is the registry record
 * from src/core/capability.cpp (canonical table, or the v3 catalog entry fed
 * at startup), never a per-handler list. It rejects, in this order:
 *   - an unknown argument key (additionalProperties=false),
 *   - a present argument of the wrong JSON type,
 *   - a missing required argument.
 * Every rejection is JSON-RPC -32602 and names the offending key. Handler
 * checks remain as defence in depth; this boundary is authoritative.
 * ========================================================================= */

bool json_is_integer(const cyber::json::Value& value) {
    return value.kind == cyber::json::Value::Kind::Number &&
           value.literal.find_first_of(".eE") == std::string::npos;
}

bool json_matches_type(const cyber::json::Value& value, std::string_view type) {
    using K = cyber::json::Value::Kind;
    if (type == "object") return value.kind == K::Object;
    if (type == "array") return value.kind == K::Array;
    if (type == "string") return value.kind == K::String;
    if (type == "boolean") return value.kind == K::Bool;
    if (type == "number") return value.kind == K::Number;
    if (type == "integer") return json_is_integer(value);
    if (type == "null") return value.kind == K::Null;
    return true; /* an unknown type keyword constrains nothing */
}

bool json_values_equal(const cyber::json::Value& a, const cyber::json::Value& b) {
    if (a.kind != b.kind) return false;
    switch (a.kind) {
        case cyber::json::Value::Kind::Null:   return true;
        case cyber::json::Value::Kind::Bool:   return a.boolean == b.boolean;
        case cyber::json::Value::Kind::Number: return a.literal == b.literal;
        case cyber::json::Value::Kind::String: return a.text == b.text;
        default: return false; /* enum members are scalars */
    }
}

/* Recursive check of one value against one schema object. `name` is the
 * argument key the error message must name. */
bool validate_schema_value(const cyber::json::Value& schema, const cyber::json::Value& value,
                           const std::string& name, std::string& err) {
    const cyber::json::Value* type = schema.find("type");
    if (type != nullptr && type->kind == cyber::json::Value::Kind::String &&
        !json_matches_type(value, type->text)) {
        err = "Invalid params: '" + name + "' must be a " + type->text;
        return false;
    }
    const cyber::json::Value* enum_values = schema.find("enum");
    if (enum_values != nullptr && enum_values->kind == cyber::json::Value::Kind::Array) {
        bool matched = false;
        std::string allowed;
        for (const cyber::json::Value& candidate : enum_values->items) {
            if (!allowed.empty()) allowed += ",";
            std::string rendered;
            cyber::json::serialize(candidate, &rendered);
            allowed += rendered;
            if (json_values_equal(value, candidate)) matched = true;
        }
        if (!matched) {
            err = "Invalid params: '" + name + "' must be one of [" + allowed + "]";
            return false;
        }
    }
    if (value.kind == cyber::json::Value::Kind::Object) {
        const cyber::json::Value* properties = schema.find("properties");
        const cyber::json::Value* additional = schema.find("additionalProperties");
        const bool closed = additional != nullptr &&
                            additional->kind == cyber::json::Value::Kind::Bool &&
                            !additional->boolean;
        /* Unknown keys first: a key the tool does not declare is never
         * silently ignored. */
        for (const auto& field : value.fields) {
            const cyber::json::Value* property =
                properties != nullptr &&
                        properties->kind == cyber::json::Value::Kind::Object
                    ? properties->find(field.first)
                    : nullptr;
            if (property == nullptr && closed) {
                err = "Invalid params: unknown argument '" + field.first + "'";
                return false;
            }
        }
        for (const auto& field : value.fields) {
            const cyber::json::Value* property =
                properties != nullptr &&
                        properties->kind == cyber::json::Value::Kind::Object
                    ? properties->find(field.first)
                    : nullptr;
            if (property != nullptr &&
                !validate_schema_value(*property, field.second, field.first, err)) {
                return false;
            }
        }
        const cyber::json::Value* required = schema.find("required");
        if (required != nullptr && required->kind == cyber::json::Value::Kind::Array) {
            for (const cyber::json::Value& item : required->items) {
                if (item.kind != cyber::json::Value::Kind::String) continue;
                if (value.find(item.text) == nullptr) {
                    err = "Invalid params: '" + item.text + "' is required";
                    return false;
                }
            }
        }
    }
    if (value.kind == cyber::json::Value::Kind::Array) {
        const cyber::json::Value* items = schema.find("items");
        if (items != nullptr && items->kind == cyber::json::Value::Kind::Object) {
            for (const cyber::json::Value& element : value.items) {
                if (!validate_schema_value(*items, element, name, err)) return false;
            }
        }
    }
    return true;
}

/* Validates one tools/call arguments object against its registry schema.
 * A tool with no schema is not validated here (dispatch types it); every
 * advertised tool has one by construction. */
bool validate_tool_arguments(std::string_view tool, const std::string& args_json,
                             std::string& err) {
    const std::string schema_json = cyber::capability::mcp_tool_input_schema(tool);
    if (schema_json.empty()) return true;
    const cyber::json::ParseResult schema = cyber::json::parse(schema_json);
    if (!schema.ok || schema.value.kind != cyber::json::Value::Kind::Object) {
        err = "Invalid params: tool schema is not an object";
        return false;
    }
    const cyber::json::ParseResult args =
        cyber::json::parse(args_json.empty() ? std::string_view("{}") : std::string_view(args_json));
    if (!args.ok || args.value.kind != cyber::json::Value::Kind::Object) {
        err = "Invalid params: arguments must be a JSON object";
        return false;
    }
    return validate_schema_value(schema.value, args.value, std::string(tool), err);
}

/* `client_id` is the federation scope selector, read at the boundary. It is
 * removed from the arguments a handler re-parses so no handler mistakes it for
 * a tool-specific key. */
std::string arguments_without_client_selector(const std::string& args_json) {
    if (args_json.empty()) return args_json;
    cyber::json::ParseResult parsed = cyber::json::parse(args_json);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        return args_json;
    }
    auto& fields = parsed.value.fields;
    fields.erase(std::remove_if(fields.begin(), fields.end(),
                                [](const auto& field) { return field.first == "client_id"; }),
                 fields.end());
    std::string out;
    if (!cyber::json::serialize(parsed.value, &out)) return args_json;
    return out;
}



/* harness_rdf_query (Plan 30 DSC-09 / REQ-30-46): the MCP consumer of the
 * SPARQL engine over the live HyperKG RDF projection.
 *
 * Arguments: { sparql (required, non-empty), format: json|turtle (default
 * json), limit: 0..1000 (default 100) }. `query` is accepted as the deprecated
 * alias of `sparql`. Every string argument goes through the U08 airlock
 * (string_arg -> guard_string_arg). The projection entry point is
 * sparql_query_kg (export_quads + sparql_query), never a parallel store. A
 * malformed or out-of-subset query is a typed -32602; an absent KG source is
 * NODATA:no-rdf-source; an engine failure is -32001. Rows beyond `limit` are
 * dropped and reported as truncated:true, never silently. */
ToolExecResult execute_rdf_query(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"sparql", "query", "format", "limit"}, err)) {
        return tool_fail(-32602, err);
    }
    std::string query;
    if (args.has("sparql")) {
        if (!string_arg(args, "sparql", query, true, err, 1)) return tool_fail(-32602, err);
    } else if (args.has("query")) {
        if (!string_arg(args, "query", query, true, err, 1)) return tool_fail(-32602, err);
    } else {
        return tool_fail(-32602, "Invalid params: sparql is required");
    }
    std::string format = "json";
    if (!string_arg(args, "format", format, false, err, 1)) return tool_fail(-32602, err);
    if (format != "json" && format != "turtle") {
        return tool_fail(-32602, "Invalid params: format must be json or turtle");
    }
    long long limit = 100;
    if (!integer_arg(args, "limit", limit, 0, 1000, err)) return tool_fail(-32602, err);

    if (ctx.lattice == nullptr) return read_nodata("no-rdf-source");
    try {
        return ctx.lattice->with_read_lock(
        [&](const cyber::kg::HyperKG& kg, const auto&, const auto&) -> ToolExecResult {
            cyber::rdf::IriMap iri;
            cyber::rdf::SparqlResult res = cyber::rdf::sparql_query_kg(kg, iri, query);
            if (!res.ok) {
                const bool invalid =
                    res.error.starts_with("NODATA:sparql-parse:") ||
                    res.error.starts_with("NODATA:sparql-unsupported:");
                return tool_fail(invalid ? -32602 : -32001,
                                 res.error.empty() ? "NODATA:sparql-failed" : res.error);
            }
            const std::size_t matched = res.rows.size();
            bool truncated = false;
            cyber::rdf::cap_sparql_rows(res, static_cast<std::size_t>(limit), truncated);

            std::string out = "{\"verdict\":\"OK:rdf-query\",\"format\":" + jstr(format) +
                              ",\"variables\":[";
            for (size_t i = 0; i < res.variables.size(); ++i) {
                if (i > 0) out += ",";
                out += jstr(res.variables[i]);
            }
            out += "],\"row_count\":" + std::to_string(res.rows.size()) +
                   ",\"matched_rows\":" + std::to_string(matched) +
                   ",\"limit\":" + std::to_string(limit) +
                   ",\"truncated\":" + jbool(truncated);
            if (format == "turtle") {
                out += ",\"turtle\":" + jstr(cyber::rdf::sparql_rows_to_turtle(res));
            } else {
                out += ",\"rows\":[";
                for (size_t r = 0; r < res.rows.size(); ++r) {
                    if (r > 0) out += ",";
                    out += "{";
                    bool first = true;
                    for (const auto& [name, value] : res.rows[r].values) {
                        if (!first) out += ",";
                        first = false;
                        out += jstr(name) + ":" + jstr(value);
                    }
                    out += "}";
                }
                out += "]";
            }
            out += "}";
            return read_ok(out);
        });
    } catch (const std::exception& e) {
        return read_nodata("sparql-error:" + bounded_str(e.what(), 120));
    }
}

/* ---------------------------------------------------------------------------
 * Token-budget resolution for operator query tools
 * ---------------------------------------------------------------------------
 *
 * A query's token budget is never a magic literal. The ceiling is the live
 * model's usable context: the ctxm::LimitRegistry row for the selected
 * (provider, model), partitioned with the documented BrainFog output reserve
 * (brainfog_usable_tokens = window - clamp(window/8, 1024, 65536)). The floor
 * is a small safety minimum so a degenerate request can never resolve to
 * zero. An explicit request moves inside [floor, ceiling] and is receipted as
 * floored/clamped when it does not land exactly; 0 means "derive the
 * ceiling". A larger model window therefore always allows a larger budget,
 * and a smaller one still fits.
 */
struct TokenBudgetResolution {
    uint64_t    requested  = 0;
    uint64_t    resolved   = 0;
    uint64_t    floor      = 0;
    uint64_t    ceiling    = 0;
    std::string source;     /* MODEL:<provider>/<model>:window=<n>[:<nodata>] */
    std::string adjustment; /* derived | request | floored:<n> | clamped:<n> */
};

constexpr uint64_t kTokenBudgetFloor = 256;

TokenBudgetResolution resolve_token_budget(uint64_t requested,
                                           const McpReadContext& ctx) {
    TokenBudgetResolution out;
    out.requested = requested;
    out.floor     = kTokenBudgetFloor;
    uint64_t window = 0;
    if (ctx.limits != nullptr) {
        const cyber::ctxm::ProviderLimit row = ctx.limits->limit(ctx.provider, ctx.model);
        window = row.window_tokens;
        out.source = "MODEL:" + row.provider + "/" + row.model + ":window=" +
                     std::to_string(row.window_tokens);
        /* The ceiling below is the output-side BrainFog partition, so the
         * registry's prompt-side reserve policy is not what bounds it; only an
         * unknown window is carried into the provenance. */
        if (row.nodata_reason == "NODATA:window-unknown") {
            out.source += ":" + row.nodata_reason;
        }
    } else {
        window = cyber::ctxm::LimitsConfig{}.default_window_tokens;
        out.source = "NODATA:limit-registry-absent:window=" + std::to_string(window);
    }
    /* The ceiling comes from the window, never from a caller literal. A
     * window beyond the BrainFog partition's uint32 domain is saturated (the
     * partition is monotonic, so the ceiling stays the largest representable). */
    const uint64_t capped_window = std::min<uint64_t>(window, UINT32_MAX);
    out.ceiling = cyber::ctxm::brainfog_usable_tokens(
        static_cast<uint32_t>(capped_window));
    if (out.ceiling < out.floor) {
        /* The window is the authority even when it is smaller than the safety
         * floor: resolve to it (typed) instead of silently returning zero. */
        out.resolved   = std::max<uint64_t>(out.ceiling, 1);
        out.adjustment = "window-below-floor:" + std::to_string(out.ceiling);
        return out;
    }
    if (requested == 0) {
        out.resolved   = out.ceiling;
        out.adjustment = "derived";
    } else if (requested < out.floor) {
        out.resolved   = out.floor;
        out.adjustment = "floored:" + std::to_string(requested);
    } else if (requested > out.ceiling) {
        out.resolved   = out.ceiling;
        out.adjustment = "clamped:" + std::to_string(requested);
    } else {
        out.resolved   = requested;
        out.adjustment = "request";
    }
    return out;
}

/* Budget fields shared by every query response and its projection receipt. */
std::string token_budget_json(const TokenBudgetResolution& budget) {
    return "\"max_tokens\":" + std::to_string(budget.resolved) +
           ",\"max_tokens_requested\":" + std::to_string(budget.requested) +
           ",\"max_tokens_floor\":" + std::to_string(budget.floor) +
           ",\"max_tokens_ceiling\":" + std::to_string(budget.ceiling) +
           ",\"max_tokens_source\":" + jstr(budget.source) +
           ",\"max_tokens_adjustment\":" + jstr(budget.adjustment);
}


std::string hex_bytes(const uint8_t* data, size_t count) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(count * 2);
    for (size_t i = 0; i < count; ++i) {
        out.push_back(kHex[data[i] >> 4]);
        out.push_back(kHex[data[i] & 0x0fu]);
    }
    return out;
}

ToolExecResult execute_fleet_list_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"state_filter", "include_diff_stats"}, err)) {
        return tool_fail(-32602, err);
    }
    std::string state_filter = "ALL";
    if (!string_arg(args, "state_filter", state_filter, false, err, 0, 32)) {
        return tool_fail(-32602, err);
    }
    if (state_filter.empty()) state_filter = "ALL";
    if (state_filter != "ALL" && state_filter != "LIVE" && state_filter != "RESERVED" &&
        state_filter != "INTERRUPTED" && state_filter != "REAPED") {
        return tool_fail(-32602,
                         "Invalid params: state_filter must be ALL|LIVE|RESERVED|INTERRUPTED|REAPED");
    }
    bool include_diff_stats = true;
    if (!bool_arg(args, "include_diff_stats", include_diff_stats, err)) {
        return tool_fail(-32602, err);
    }

    /* Durable fleet store with a typed, non-fatal reattach (mirrors cyberd's
     * open_fleet_supervisor). A corrupt/legacy row
     * (NODATA:live-lane-without-session:<lane>), an unreadable store or an
     * unsupported schema is logged to stderr and the bridge continues with a
     * fresh in-memory store instead of aborting the MCP server. stdout is the
     * JSON-RPC stream, so diagnostics never go there. The durable DB is never
     * deleted or rewritten by this read-only bridge. */
    const std::string fleet_db_path =
        ctx.fleet_db_path.empty() ? ctx.repo_root + "/build/cyberd_fleet.db"
                                  : ctx.fleet_db_path;
    std::optional<cyber::fleet::FleetSupervisor> durable;
    std::string attach_nodata;
    try {
        durable.emplace(24u, fleet_db_path);
    } catch (const std::exception& e) {
        attach_nodata = "fleet-store-unavailable:" + bounded_str(e.what(), 120);
        std::fprintf(stderr, "fleet_store NODATA:reattach-failed:%s path=%s fallback=in-memory\n",
                     e.what(), fleet_db_path.c_str());
    }
    cyber::fleet::FleetSupervisor in_memory(24u);
    cyber::fleet::FleetSupervisor& supervisor = durable ? *durable : in_memory;
    const bool durable_store = durable.has_value();

    std::vector<cyber::fleet::LaneRecord> lanes;
    try {
        lanes = supervisor.fleet_list();
    } catch (const std::exception& e) {
        return read_nodata("fleet-store-read-failed:" + bounded_str(e.what(), 120));
    }
    /* An in-memory supervisor is not evidence that the live fleet is empty:
     * without the durable store no lane can be observed, so say so instead of
     * fabricating an empty fleet. A durable store with zero rows IS evidence. */
    if (!durable_store && lanes.empty()) {
        return read_nodata(attach_nodata.empty() ? "fleet-supervisor-has-no-lanes"
                                                 : attach_nodata);
    }

    std::string rows;
    size_t shown = 0;
    for (const auto& lane : lanes) {
        bool selected = state_filter == "ALL";
        if (!selected && state_filter == "LIVE") {
            selected = cyber::fleet::lane_state_is_live(lane.state);
        } else if (!selected && state_filter == "RESERVED") {
            selected = lane.state == cyber::fleet::LaneState::Reserved;
        } else if (!selected && state_filter == "INTERRUPTED") {
            selected = lane.state == cyber::fleet::LaneState::Interrupted;
        } else if (!selected && state_filter == "REAPED") {
            selected = lane.state == cyber::fleet::LaneState::Reaped;
        }
        if (!selected) continue;
        if (shown > 0) rows += ",";
        rows += "{\"lane_id\":" + jstr(lane.lane_id) +
                ",\"session_id\":" + jstr(lane.session_id) +
                ",\"pid\":" + std::to_string(lane.pid) +
                ",\"state\":" + jstr(cyber::fleet::lane_state_name(lane.state)) +
                ",\"live\":" + jbool(cyber::fleet::lane_state_is_live(lane.state)) +
                ",\"owned_files\":" + std::to_string(lane.owned_files.size()) +
                ",\"started_at_ns\":" + std::to_string(lane.started_at_ns) +
                ",\"last_part_at_ns\":" + std::to_string(lane.last_part_at_ns) +
                ",\"resume_attempts\":" + std::to_string(lane.resume_attempts) +
                ",\"peak_rss_bytes\":" + std::to_string(lane.peak_rss_bytes) +
                ",\"last_error\":" + jstr(bounded_str(lane.last_error, 160));
        if (include_diff_stats) {
            rows += ",\"diff_files\":" + std::to_string(lane.diff_files) +
                    ",\"diff_added\":" + std::to_string(lane.diff_added) +
                    ",\"diff_deleted\":" + std::to_string(lane.diff_deleted);
        }
        rows += "}";
        ++shown;
    }
    return read_ok("{\"verdict\":\"OK:fleet-list\",\"source\":\"fleet-supervisor\","
                   "\"durable_store\":" + jbool(durable_store) +
                   ",\"db_path\":" + jstr(fleet_db_path) +
                   ",\"state_filter\":" + jstr(state_filter) +
                   ",\"include_diff_stats\":" + jbool(include_diff_stats) +
                   ",\"count\":" + std::to_string(shown) +
                   ",\"open_slots\":" + std::to_string(supervisor.open_slot_count()) +
                   ",\"lanes\":[" + rows + "]}");
}

/* Latest L5 CMBEI row from the iso_frontier ledger. Returns false when the
 * ledger, the table or the row is absent/invalid; the caller types that. */
bool read_latest_cmbei(const std::string& repo_root, std::string& out_json) {
    const char* env = std::getenv("CYBER_ISO_FRONTIER_DB");
    const std::string path = (env != nullptr && env[0] != '\0')
                                 ? std::string(env)
                                 : repo_root + "/.cyber/iso_frontier.db";
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) return false;
    try {
        cyber::storage::ReadOnlyConnection rd(path);
        std::vector<std::vector<std::string>> rows;
        std::string qerr;
        const int rc = query_rows_text(
            rd.raw(),
            "SELECT run_id,cmbei,invariance_i,mean_seal_rate,verdict,receipt_sha256"
            " FROM cmbei_runs ORDER BY created_at_ns DESC LIMIT 1",
            6, rows, qerr, 1);
        if (rc != SQLITE_OK || rows.empty() || rows[0].size() < 6) return false;
        const auto number = [](const std::string& text) -> std::string {
            char* end = nullptr;
            const double value = std::strtod(text.c_str(), &end);
            if (text.empty() || end == nullptr || *end != '\0' || !std::isfinite(value)) {
                return {};
            }
            return text;
        };
        const std::string cmbei = number(rows[0][1]);
        const std::string invariance = number(rows[0][2]);
        const std::string seal = number(rows[0][3]);
        if (cmbei.empty() || invariance.empty() || seal.empty()) return false;
        out_json = "{\"run_id\":" + jstr(rows[0][0]) + ",\"cmbei\":" + cmbei +
                   ",\"invariance_i\":" + invariance + ",\"mean_seal_rate\":" + seal +
                   ",\"verdict\":" + jstr(rows[0][4]) +
                   ",\"receipt_sha256\":" + jstr(rows[0][5]) + "}";
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

ToolExecResult execute_iso_profile_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"provider", "model", "include_cmbei"}, err)) {
        return tool_fail(-32602, err);
    }
    std::string provider;
    std::string model;
    if (!string_arg(args, "provider", provider, false, err, 0, 256)) {
        return tool_fail(-32602, err);
    }
    if (!string_arg(args, "model", model, false, err, 0, 256)) {
        return tool_fail(-32602, err);
    }
    bool include_cmbei = true;
    if (!bool_arg(args, "include_cmbei", include_cmbei, err)) {
        return tool_fail(-32602, err);
    }
    if (provider.empty() != model.empty()) {
        return tool_fail(-32602, "Invalid params: provider and model must be supplied together");
    }
    if (provider.empty()) return read_nodata("profile-selector-absent");

    const char* env = std::getenv("CYBER_ISO_MATRIX_PATH");
    const std::string path = (env != nullptr && env[0] != '\0')
                                 ? std::string(env)
                                 : ctx.repo_root + "/.cyber/iso_matrix.json";
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) return read_nodata("iso-matrix-absent");
    const std::unique_ptr<cyber::iso::CalibrationMatrix> matrix =
        cyber::iso::CalibrationMatrix::load(path);
    if (!matrix) return read_nodata("iso-matrix-unreadable");
    const cyber::iso::ModelIsoProfile profile =
        matrix->profile_or_conservative_prior(provider, model);
    /* A conservative prior is a planning estimate, not a measurement. */
    if (profile.calibration_state.rfind("NODATA", 0) == 0 ||
        profile.effective_context_cliff == 0) {
        return read_nodata("iso-uncalibrated:" + provider + "/" + model);
    }
    std::string cmbei_json;
    if (include_cmbei) {
        if (!read_latest_cmbei(ctx.repo_root, cmbei_json)) {
            return read_nodata("cmbei-run-absent");
        }
    }
    const cyber::iso::TaskComplexityVector task{};
    const cyber::iso::DispatchContract contract =
        cyber::iso::compute_dispatch_contract(profile, task);
    if (!contract.nodata_reason.empty()) {
        const std::string reason = contract.nodata_reason.rfind("NODATA:", 0) == 0
                                       ? contract.nodata_reason.substr(7)
                                       : contract.nodata_reason;
        return read_nodata("dispatch-contract:" + reason);
    }
    std::string out = "{\"verdict\":\"OK:iso-profile\"" +
                      std::string(",\"provider\":") + jstr(profile.provider) +
                      ",\"model\":" + jstr(profile.model) +
                      ",\"dialect\":" + jstr(cyber::iso::dialect_family_name(profile.dialect)) +
                      ",\"reasoning_channel\":" +
                      jstr(cyber::iso::reasoning_channel_name(profile.reasoning_channel)) +
                      ",\"nominal_window_tokens\":" +
                      std::to_string(profile.nominal_window_tokens) +
                      ",\"effective_context_cliff\":" +
                      std::to_string(profile.effective_context_cliff) +
                      ",\"effective_horizon_steps\":" +
                      std::to_string(profile.effective_horizon_steps) +
                      ",\"calibrated_hole_cap_tok\":" +
                      std::to_string(profile.calibrated_hole_cap_tok) +
                      ",\"capability_lcb\":" + std::to_string(profile.capability_lcb()) +
                      ",\"conformal_q_hat\":" + std::to_string(profile.conformal_q_hat) +
                      ",\"reasoning_ratio\":" +
                      std::to_string(profile.mean_reasoning_overhead_ratio) +
                      ",\"live_observations\":" +
                      std::to_string(profile.live_observations) +
                      ",\"calibration_state\":" + jstr(profile.calibration_state) +
                      ",\"probe_receipt_sha256\":" + jstr(profile.probe_receipt_sha256) +
                      ",\"dispatch_contract\":{\"effective_prompt_budget\":" +
                      std::to_string(contract.effective_prompt_budget) +
                      ",\"max_hole_tokens\":" + std::to_string(contract.max_hole_tokens) +
                      ",\"max_output_tokens\":" + std::to_string(contract.max_output_tokens) +
                      ",\"decomposition_depth\":" +
                      std::to_string(contract.decomposition_depth) +
                      ",\"few_shot_recipe_count\":" +
                      std::to_string(contract.few_shot_recipe_count) +
                      ",\"ttc_candidate_width\":" +
                      std::to_string(contract.ttc_candidate_width) +
                      ",\"verify_every_n_holes\":" +
                      std::to_string(contract.verify_every_n_holes) +
                      ",\"contract_sha256\":" + jstr(contract.contract_sha256) + "}";
    if (include_cmbei) out += ",\"cmbei\":" + cmbei_json;
    out += ",\"matrix_sha256\":" + jstr(matrix->canonical_sha256()) + "}";
    return read_ok(out);
}

ToolExecResult execute_frontier_arena_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {"engine_id"}, err)) return tool_fail(-32602, err);
    std::string engine_id = "ALL";
    if (!string_arg(args, "engine_id", engine_id, false, err, 0, 8)) {
        return tool_fail(-32602, err);
    }
    if (engine_id.empty()) engine_id = "ALL";
    bool pattern_ok = engine_id == "ALL";
    if (!pattern_ok && engine_id.size() == 3 && engine_id[0] == 'E') {
        const int n = (engine_id[1] - '0') * 10 + (engine_id[2] - '0');
        pattern_ok = n >= 1 && n <= 12;
    }
    if (!pattern_ok) {
        return tool_fail(-32602, "Invalid params: engine_id must match ^(ALL|E0[1-9]|E1[0-2])$");
    }

    cyber::frontier::FrontierArena arena;
    const std::vector<std::string> ids = arena.engine_ids();
    if (ids.empty()) return read_nodata("no-frontier-engines-registered");

    std::vector<std::string> selected;
    if (engine_id == "ALL") {
        selected = ids;
    } else {
        if (arena.find(engine_id) == nullptr) {
            return read_nodata("frontier-engine-not-registered:" + engine_id);
        }
        selected.push_back(engine_id);
    }

    std::string engines;
    bool first_engine = true;
    for (const std::string& id : selected) {
        const cyber::frontier::ArenaEngineHooks* hooks = arena.find(id);
        if (hooks == nullptr) continue;
        const std::optional<cyber::frontier::ArenaStatus> status = arena.status_of(id);
        if (!first_engine) engines += ",";
        first_engine = false;
        engines += "{\"engine_id\":" + jstr(hooks->engine_id) +
                   ",\"name\":" + jstr(hooks->engine_name) +
                   ",\"mathematical_family\":" + jstr(hooks->mathematical_family) +
                   ",\"matched_control_id\":" + jstr(hooks->matched_control_id) +
                   ",\"execution_class\":" + jstr(hooks->execution_class) +
                   ",\"status\":" +
                   jstr(status.has_value()
                            ? cyber::frontier::arena_status_name(*status)
                            : std::string("UNEVALUATED")) +
                   ",\"trial_count\":" + std::to_string(arena.trial_count(id)) + "}";
    }
    return read_ok("{\"verdict\":\"OK:frontier-arena\",\"registered\":" +
                   std::to_string(ids.size()) + ",\"engine_id\":" + jstr(engine_id) +
                   ",\"engines\":[" + engines + "],\"negative_receipts\":" +
                   std::to_string(arena.negative_receipts().size()) + "}");
}

ToolExecResult execute_uscwm_query_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"mode", "target", "max_tokens"}, err)) {
        return tool_fail(-32602, err);
    }
    std::string mode;
    std::string target;
    if (!string_arg(args, "mode", mode, true, err, 1, 32)) return tool_fail(-32602, err);
    static constexpr std::string_view kModes[] = {
        "blast", "clones", "coupling", "drift", "cache", "fusion", "hnsw", "tda",
    };
    bool mode_ok = false;
    for (const std::string_view m : kModes) {
        if (mode == m) {
            mode_ok = true;
            break;
        }
    }
    if (!mode_ok) return tool_fail(-32602, "Invalid params: unknown mode");
    if (!string_arg(args, "target", target, true, err, 1, 512)) return tool_fail(-32602, err);
    long long max_tokens = 0; /* 0 = derive from the live model window */
    if (!integer_arg(args, "max_tokens", max_tokens, 0,
                     std::numeric_limits<long long>::max(), err)) {
        return tool_fail(-32602, err);
    }
    const TokenBudgetResolution budget =
        resolve_token_budget(static_cast<uint64_t>(max_tokens), ctx);

    /* target = <CYBUSC01 generation path>[#<seed node ids>]. The seed fragment
     * is meaningful only for the reverse-closure blast query. */
    std::string store_path = target;
    std::string seed_spec;
    const size_t hash = target.find('#');
    if (hash != std::string::npos) {
        store_path = target.substr(0, hash);
        seed_spec = target.substr(hash + 1);
        if (store_path.empty() || seed_spec.empty()) {
            return tool_fail(-32602, "Invalid params: empty generation path or seed list");
        }
        if (mode != "blast") {
            return tool_fail(-32602,
                             "Invalid params: a seed fragment is only valid for mode=blast");
        }
    }
    const std::filesystem::path raw_path(store_path);
    if (raw_path.is_relative()) {
        store_path = (std::filesystem::path(ctx.repo_root) / raw_path).string();
    }
    std::error_code ec;
    if (!std::filesystem::exists(store_path, ec) || ec) {
        return read_nodata("uscwm-generation-absent");
    }

    cyber::uscwm::UscwmMmapStore store;
    std::string open_err;
    if (!store.open(store_path, &open_err)) {
        return read_nodata("uscwm-generation-invalid:" + bounded_str(open_err, 80));
    }
    const cyber::uscwm::UscwmHeader& header = store.header();
    const uint32_t node_count = store.reverse().node_count;
    if (node_count == 0 || store.nodes().count == 0) return read_nodata("empty-generation");
    const std::string generation = hex_bytes(header.generation_root_sha256, 32);
    const std::string base = ",\"generation_sha256\":" + jstr(generation) +
                            ",\"epoch\":" + std::to_string(header.epoch) +
                            ",\"node_count\":" + std::to_string(node_count) +
                            ",\"fwd_edges\":" + std::to_string(header.fwd_edge_count) +
                            ",\"rev_edges\":" + std::to_string(header.rev_edge_count) +
                            "," + token_budget_json(budget);

    if (mode == "blast") {
        std::vector<uint32_t> seeds;
        if (!seed_spec.empty()) {
            size_t start = 0;
            while (start <= seed_spec.size()) {
                const size_t comma = seed_spec.find(',', start);
                const std::string token = seed_spec.substr(
                    start, comma == std::string::npos ? std::string::npos : comma - start);
                uint32_t value = 0;
                const auto parsed =
                    std::from_chars(token.data(), token.data() + token.size(), value);
                if (token.empty() || parsed.ec != std::errc() ||
                    parsed.ptr != token.data() + token.size() || value >= node_count) {
                    return tool_fail(-32602, "Invalid params: seed node id out of range");
                }
                seeds.push_back(value);
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
        } else {
            for (uint32_t n = 0; n < node_count; ++n) {
                if (store.reverse().row_end(n) > store.reverse().row_begin(n)) {
                    seeds.push_back(n);
                }
            }
            if (seeds.empty()) return read_nodata("no-nodes-with-dependents");
        }
        const cyber::uscwm::ClosureResult closure =
            cyber::uscwm::compute_reverse_closure_hybrid(
                node_count, store.reverse().row_ptr, store.reverse().edges, seeds, true);
        const size_t budget_nodes =
            std::max<size_t>(1, static_cast<size_t>(budget.resolved) / 8);
        std::string ids;
        size_t emitted = 0;
        for (const uint32_t id : closure.impacted_nodes) {
            if (emitted >= budget_nodes) break;
            if (emitted > 0) ids += ",";
            ids += std::to_string(id);
            ++emitted;
        }
        const size_t dropped = closure.impacted_nodes.size() - emitted;
        return read_ok("{\"verdict\":\"OK:uscwm-blast\",\"mode\":\"blast\"" + base +
                       ",\"seed_count\":" + std::to_string(seeds.size()) +
                       ",\"impacted_total\":" +
                       std::to_string(closure.impacted_nodes.size()) +
                       ",\"emitted\":" + std::to_string(emitted) +
                       ",\"used_dense_avx2\":" + jbool(closure.used_dense_avx2) +
                       ",\"bfs_depth\":" + std::to_string(closure.bfs_depth) +
                       ",\"projection_loss_receipt\":{\"max_tokens\":" +
                       std::to_string(budget.resolved) + ",\"requested\":" +
                       std::to_string(budget.requested) + ",\"ceiling\":" +
                       std::to_string(budget.ceiling) + ",\"adjustment\":" +
                       jstr(budget.adjustment) + ",\"emitted\":" +
                       std::to_string(emitted) + ",\"dropped\":" +
                       std::to_string(dropped) + ",\"lossless\":" +
                       jbool(dropped == 0) + "},\"impacted_nodes\":[" + ids + "]}");
    }

    if (mode == "clones") {
        const auto& nodes = store.nodes();
        std::map<uint64_t, uint32_t> exact;
        std::map<uint64_t, uint32_t> norm_id;
        std::map<uint64_t, uint32_t> norm_lit;
        for (uint32_t i = 0; i < node_count; ++i) {
            ++exact[nodes.hashes[i].t1_exact64];
            ++norm_id[nodes.hashes[i].t2_norm_id64];
            ++norm_lit[nodes.hashes[i].t3_norm_lit64];
        }
        const auto group_stats = [](const std::map<uint64_t, uint32_t>& groups,
                                    size_t& duplicate_groups, size_t& duplicate_nodes) {
            for (const auto& entry : groups) {
                if (entry.second > 1) {
                    ++duplicate_groups;
                    duplicate_nodes += entry.second - 1;
                }
            }
        };
        size_t g1 = 0, n1 = 0, g2 = 0, n2 = 0, g3 = 0, n3 = 0;
        group_stats(exact, g1, n1);
        group_stats(norm_id, g2, n2);
        group_stats(norm_lit, g3, n3);
        return read_ok("{\"verdict\":\"OK:uscwm-clones\",\"mode\":\"clones\"" + base +
                       ",\"type1_exact\":{\"duplicate_groups\":" + std::to_string(g1) +
                       ",\"duplicate_nodes\":" + std::to_string(n1) +
                       "},\"type2_norm_id\":{\"duplicate_groups\":" + std::to_string(g2) +
                       ",\"duplicate_nodes\":" + std::to_string(n2) +
                       "},\"type3_norm_lit\":{\"duplicate_groups\":" + std::to_string(g3) +
                       ",\"duplicate_nodes\":" + std::to_string(n3) + "}}");
    }

    /* coupling/drift/cache/fusion/hnsw/tda are Planes P3-P9: their indexes are
     * not part of a base CYBUSC01 generation, so they are typed absence. */
    store.close();
    return read_nodata(mode + "-plane-not-materialized");
}

/* Strict JSON field readers for one AstPatchOp object. */
bool ast_read_optional_string(const cyber::json::Value& object, const char* key,
                              std::string& out, std::string& err) {
    const cyber::json::Value* field = object.find(key);
    if (field == nullptr) return true;
    if (field->kind != cyber::json::Value::Kind::String) {
        err = std::string("Invalid params: op.") + key + " must be a string";
        return false;
    }
    out = field->text;
    return true;
}

bool ast_read_u32(const cyber::json::Value& object, const char* key, uint32_t& out,
                  bool required, std::string& err) {
    const cyber::json::Value* field = object.find(key);
    if (field == nullptr) {
        if (required) err = std::string("Invalid params: op.") + key + " is required";
        return !required;
    }
    if (field->kind != cyber::json::Value::Kind::Number || field->number < 0.0 ||
        field->number > static_cast<double>(UINT32_MAX) ||
        std::floor(field->number) != field->number) {
        err = std::string("Invalid params: op.") + key + " must be a uint32";
        return false;
    }
    out = static_cast<uint32_t>(field->number);
    return true;
}

bool ast_read_strings(const cyber::json::Value& object, const char* key,
                      std::vector<std::string>& out, std::string& err) {
    const cyber::json::Value* field = object.find(key);
    if (field == nullptr) return true;
    if (field->kind != cyber::json::Value::Kind::Array) {
        err = std::string("Invalid params: op.") + key + " must be an array of strings";
        return false;
    }
    for (const auto& item : field->items) {
        if (item.kind != cyber::json::Value::Kind::String) {
            err = std::string("Invalid params: op.") + key + " must be an array of strings";
            return false;
        }
        std::string guard_err;
        if (!guard_string_arg(item.text, key, guard_err)) {
            err = guard_err;
            return false;
        }
        out.push_back(item.text);
    }
    return true;
}

ToolExecResult execute_ast_crdt_check_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {"base_tree_sha256", "ops_json"}, err)) {
        return tool_fail(-32602, err);
    }
    std::string base_tree;
    std::string ops_json;
    if (!string_arg(args, "base_tree_sha256", base_tree, true, err, 8, 64)) {
        return tool_fail(-32602, err);
    }
    if (!string_arg(args, "ops_json", ops_json, true, err, 2, 32768)) {
        return tool_fail(-32602, err);
    }

    const cyber::json::ParseResult parsed = cyber::json::parse(ops_json, 16);
    if (!parsed.ok) {
        return tool_fail(-32602, std::string("Invalid params: ops_json: ") +
                                     cyber::json::parse_error_name(parsed.error));
    }
    if (parsed.value.kind != cyber::json::Value::Kind::Array) {
        return tool_fail(-32602, "Invalid params: ops_json must be an array");
    }
    if (parsed.value.items.empty()) {
        return tool_fail(-32602, "Invalid params: ops_json must contain at least one op");
    }
    if (parsed.value.items.size() > cyber::lanes::AstPatchCrdt::kMaxOps) {
        return tool_fail(-32602, "Invalid params: ops_json exceeds kMaxOps");
    }

    static constexpr std::string_view kOpFields[] = {
        "op_id",       "file_path",     "ast_node_path", "kind",      "byte_start",
        "byte_end",    "base_tree_sha256", "payload",    "written_sig_syms",
        "read_sig_deps",
    };
    std::vector<cyber::lanes::AstPatchOp> ops;
    for (size_t index = 0; index < parsed.value.items.size(); ++index) {
        const cyber::json::Value& item = parsed.value.items[index];
        const std::string prefix = "Invalid params: op[" + std::to_string(index) + "]";
        if (item.kind != cyber::json::Value::Kind::Object) {
            return tool_fail(-32602, prefix + " must be an object");
        }
        for (size_t a = 0; a < item.fields.size(); ++a) {
            bool known = false;
            for (const std::string_view name : kOpFields) {
                if (item.fields[a].first == name) known = true;
            }
            if (!known) {
                return tool_fail(-32602, prefix + " has unknown field '" +
                                             item.fields[a].first + "'");
            }
            for (size_t b = a + 1; b < item.fields.size(); ++b) {
                if (item.fields[a].first == item.fields[b].first) {
                    return tool_fail(-32602, prefix + " has duplicate field '" +
                                                 item.fields[a].first + "'");
                }
            }
        }
        cyber::lanes::AstPatchOp op;
        if (!cyber::json::read_string(item, "op_id", &op.op_id) || op.op_id.empty()) {
            return tool_fail(-32602, prefix + ".op_id is required");
        }
        if (!guard_string_arg(op.op_id, "op_id", err)) return tool_fail(-32602, err);
        if (!cyber::json::read_string(item, "file_path", &op.file_path) ||
            op.file_path.empty()) {
            return tool_fail(-32602, prefix + ".file_path is required");
        }
        if (!guard_string_arg(op.file_path, "file_path", err)) return tool_fail(-32602, err);
        if (!ast_read_optional_string(item, "ast_node_path", op.ast_node_path, err)) {
            return tool_fail(-32602, err);
        }
        if (!op.ast_node_path.empty() &&
            !guard_string_arg(op.ast_node_path, "ast_node_path", err)) {
            return tool_fail(-32602, err);
        }
        if (!cyber::json::read_string(item, "base_tree_sha256", &op.base_tree_sha256) ||
            op.base_tree_sha256.empty()) {
            return tool_fail(-32602, prefix + ".base_tree_sha256 is required");
        }
        if (!guard_string_arg(op.base_tree_sha256, "base_tree_sha256", err)) {
            return tool_fail(-32602, err);
        }
        if (op.base_tree_sha256 != base_tree) {
            return tool_fail(-32602, prefix +
                                         ".base_tree_sha256 does not match base_tree_sha256");
        }
        if (!ast_read_u32(item, "byte_start", op.byte_start, true, err) ||
            !ast_read_u32(item, "byte_end", op.byte_end, true, err)) {
            return tool_fail(-32602, prefix + ": " + err);
        }
        if (op.byte_end < op.byte_start) {
            return tool_fail(-32602, prefix + ".byte_end is before byte_start");
        }
        if (const cyber::json::Value* kind = item.find("kind")) {
            if (kind->kind == cyber::json::Value::Kind::String) {
                bool matched = false;
                for (size_t k = 0; k < cyber::lanes::kAstOpKindCount; ++k) {
                    const auto candidate = static_cast<cyber::lanes::AstOpKind>(k);
                    if (kind->text == cyber::lanes::ast_op_kind_name(candidate)) {
                        op.kind = candidate;
                        matched = true;
                        break;
                    }
                }
                if (!matched) return tool_fail(-32602, prefix + ".kind is unknown");
            } else if (kind->kind == cyber::json::Value::Kind::Number &&
                       kind->number >= 0.0 &&
                       kind->number < static_cast<double>(cyber::lanes::kAstOpKindCount) &&
                       std::floor(kind->number) == kind->number) {
                op.kind = static_cast<cyber::lanes::AstOpKind>(
                    static_cast<uint8_t>(kind->number));
            } else {
                return tool_fail(-32602, prefix + ".kind must be a name or an index");
            }
        }
        if (!ast_read_optional_string(item, "payload", op.payload, err)) {
            return tool_fail(-32602, err);
        }
        if (!op.payload.empty() && !guard_string_arg(op.payload, "payload", err)) {
            return tool_fail(-32602, err);
        }
        if (!ast_read_strings(item, "written_sig_syms", op.written_sig_syms, err) ||
            !ast_read_strings(item, "read_sig_deps", op.read_sig_deps, err)) {
            return tool_fail(-32602, err);
        }
        ops.push_back(std::move(op));
    }

    cyber::lanes::AstPatchCrdt crdt;
    std::string conflicts;
    size_t pair_count = 0;
    size_t conflict_count = 0;
    for (size_t i = 0; i < ops.size(); ++i) {
        for (size_t j = i + 1; j < ops.size(); ++j) {
            ++pair_count;
            const cyber::lanes::CommutativityProof proof = crdt.prove_commutes(ops[i], ops[j]);
            if (proof.commutes) continue;
            if (conflict_count > 0) conflicts += ",";
            conflicts += "{\"a\":" + jstr(ops[i].op_id) + ",\"b\":" + jstr(ops[j].op_id) +
                         ",\"reason\":" + jstr(proof.conflict_reason) + "}";
            ++conflict_count;
        }
    }
    const bool commutes = conflict_count == 0;
    return read_ok("{\"verdict\":" +
                   jstr(commutes ? std::string("OK:commutes")
                                 : std::string("RED:non-commuting")) +
                   ",\"base_tree_sha256\":" + jstr(base_tree) +
                   ",\"ops\":" + std::to_string(ops.size()) +
                   ",\"pairs\":" + std::to_string(pair_count) +
                   ",\"commutes\":" + jbool(commutes) +
                   ",\"conflicts\":[" + conflicts + "]}");
}

ToolExecResult execute_shadow_canary_tool(const JsonArgs& args) {
    if (!args.raw.empty()) {
        return tool_fail(-32602,
                         "Invalid params: harness_shadow_canary accepts no arguments");
    }
    cyber::upgrade::ShadowTrafficMirror mirror;
    const cyber::upgrade::ParitySummary summary = mirror.summary();
    if (!summary.shadow_attached) return read_nodata("shadow-not-attached");

    const uint64_t prod_samples = mirror.prod_latency_samples();
    const uint64_t shadow_samples = mirror.shadow_latency_samples();
    const double prod_p99 = mirror.prod_p99_ms();
    const double shadow_p99 = mirror.shadow_p99_ms();
    const uint32_t prod_rss = mirror.prod_peak_rss_mib();
    const uint32_t shadow_rss = mirror.shadow_peak_rss_mib();
    const auto ratio = [](bool present, double numerator, double denominator) {
        if (!present || denominator <= 0.0) return std::string("null");
        return std::to_string(numerator / denominator);
    };
    const bool p99_ratio_ok = prod_samples > 0 && shadow_samples > 0 && shadow_p99 > 0.0;
    const bool rss_ratio_ok = shadow_rss > 0;
    return read_ok(
        "{\"verdict\":\"OK:shadow-canary\",\"attached\":true,\"shadow_pid\":" +
        std::to_string(static_cast<long long>(mirror.shadow_pid())) +
        ",\"mirrored\":" + std::to_string(summary.mirrored) +
        ",\"pending\":" + std::to_string(summary.pending) +
        ",\"dropped_backpressure\":" + std::to_string(summary.dropped_backpressure) +
        ",\"dropped_oversize\":" + std::to_string(summary.dropped_oversize) +
        ",\"matched\":" + std::to_string(summary.matched) +
        ",\"diverged\":" + std::to_string(summary.diverged) +
        ",\"e_value_divergence\":" + std::to_string(summary.e_value_divergence) +
        ",\"e_value_stop\":" + std::to_string(cyber::upgrade::kDivergenceEValueStop) +
        ",\"e_value_stop_reached\":" +
        jbool(summary.e_value_divergence >= cyber::upgrade::kDivergenceEValueStop) +
        ",\"prod_p99_ms\":" +
        (prod_samples > 0 ? std::to_string(prod_p99) : std::string("null")) +
        ",\"prod_latency_samples\":" + std::to_string(prod_samples) +
        ",\"shadow_p99_ms\":" +
        (shadow_samples > 0 ? std::to_string(shadow_p99) : std::string("null")) +
        ",\"shadow_latency_samples\":" + std::to_string(shadow_samples) +
        ",\"p99_ratio_shadow_over_prod\":" + ratio(p99_ratio_ok, shadow_p99, prod_p99) +
        ",\"prod_peak_rss_mib\":" + std::to_string(prod_rss) +
        ",\"shadow_peak_rss_mib\":" + std::to_string(shadow_rss) +
        ",\"rss_ratio_shadow_over_prod\":" +
        ratio(rss_ratio_ok, static_cast<double>(shadow_rss),
              static_cast<double>(prod_rss)) +
        ",\"shadow_crashed\":" + jbool(mirror.shadow_crashed()) + "}");
}

ToolExecResult execute_immune_audit_tool(const JsonArgs& args, McpReadContext& ctx) {
    if (!args.raw.empty()) {
        return tool_fail(-32602,
                         "Invalid params: harness_immune_audit accepts no arguments");
    }
    cyber::verify::AntiGoodhartImmuneSystem immune;
    static const std::vector<cyber::verify::BlindCanaryDefect> kNoBank;
    const cyber::verify::ImmuneAuditReport report =
        immune.run_blind_canary_sweep(ctx.repo_root, kNoBank);
    if (report.verdict.rfind("NODATA:", 0) == 0) {
        return read_nodata(report.verdict.substr(7));
    }
    std::string escaped;
    for (size_t i = 0; i < report.escaped_defect_ids.size(); ++i) {
        if (i > 0) escaped += ",";
        escaped += jstr(report.escaped_defect_ids[i]);
    }
    return read_ok(
        "{\"verdict\":" + jstr(report.verdict) +
        ",\"canaries_injected\":" + std::to_string(report.canaries_injected) +
        ",\"canaries_caught\":" + std::to_string(report.canaries_caught) +
        ",\"seal_vs_holdout_divergence\":" +
        std::to_string(report.seal_vs_holdout_divergence) +
        ",\"seal_holdout_measured\":" + jbool(report.seal_holdout_measured) +
        ",\"immune_freeze_triggered\":" + jbool(report.immune_freeze_triggered) +
        ",\"escaped_defects\":[" + escaped + "]"
        ",\"receipt_sha256\":" + jstr(report.receipt_sha256) + "}");
}

ToolExecResult execute_attest_verify_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"bundle_path"}, err)) return tool_fail(-32602, err);
    std::string bundle_path;
    if (!string_arg(args, "bundle_path", bundle_path, true, err, 1, 512)) {
        return tool_fail(-32602, err);
    }
    const std::filesystem::path raw(bundle_path);
    const std::string resolved =
        raw.is_absolute() ? bundle_path
                          : (std::filesystem::path(ctx.repo_root) / raw).string();
    std::string text;
    if (!read_text_file(resolved, text)) return read_nodata("bundle-absent");
    if (text.size() > (1024u * 1024u)) return read_nodata("bundle-too-large");
    const std::expected<cyber::attest::SovereignReleaseBundle, std::string> bundle =
        cyber::attest::deserialize_bundle(text);
    if (!bundle) return read_nodata("malformed-envelope");
    std::string detail;
    const cyber::attest::VerifyOutcome outcome =
        cyber::attest::verify_release_attestation(*bundle, nullptr, &detail);
    switch (outcome) {
        case cyber::attest::VerifyOutcome::Verified:
            return read_ok("{\"verdict\":\"OK:attest-verified\",\"version_tag\":" +
                           jstr(bundle->version_tag) +
                           ",\"canonical_bundle_sha256\":" +
                           jstr(bundle->canonical_bundle_sha256) + "}");
        case cyber::attest::VerifyOutcome::Tampered:
            return tool_fail(-32000, "RED:tampered-attestation" +
                                         (detail.empty() ? std::string()
                                                         : ":" + bounded_str(detail, 120)));
        case cyber::attest::VerifyOutcome::KeyUnavailable:
            return read_nodata("key-unavailable");
        case cyber::attest::VerifyOutcome::MalformedEnvelope:
            return read_nodata("malformed-envelope");
    }
    return read_nodata("attestation-unverifiable");
}

ToolExecResult execute_plan_audit_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args,
                        {"plans", "filter", "kind", "exec_probes", "include_entropy",
                         "include_antislop", "max_items"},
                        err)) {
        return tool_fail(-32602, err);
    }
    cyber::metrology::PlanAuditOptions opts;
    opts.repo_root = ctx.repo_root.empty() ? std::string(".") : ctx.repo_root;
    opts.filter = "remaining";
    opts.kind = "all";
    opts.max_items = 200;

    if (args.has("plans")) {
        const std::string p = args.get("plans");
        if (p.empty()) return tool_fail(-32602, "Invalid params: plans must be non-empty string");
        opts.plans.clear();
        std::size_t pos = 0;
        while (pos <= p.size()) {
            const std::size_t comma = p.find(',', pos);
            const std::string tok = p.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
            if (!tok.empty()) opts.plans.push_back(tok);
            if (comma == std::string::npos) break;
            pos = comma + 1;
        }
    }
    if (args.has("filter")) {
        const std::string f = args.get("filter");
        if (f != "all" && f != "remaining" && f != "partial" && f != "failed" &&
            f != "done" && f != "nodata") {
            return tool_fail(-32602, "Invalid params: filter must be one of all|remaining|partial|failed|done|nodata");
        }
        opts.filter = f;
    }
    if (args.has("kind")) {
        const std::string k = args.get("kind");
        if (k != "all" && k != "lane" && k != "req" && k != "cutwire" && k != "gate") {
            return tool_fail(-32602, "Invalid params: kind must be one of all|lane|req|cutwire|gate");
        }
        opts.kind = k;
    }
    auto parse_bool_param = [&](std::string_view key, bool& target) -> bool {
        auto it = args.raw.find(std::string(key));
        if (it == args.raw.end()) return true;
        if (it->second == "true") { target = true; return true; }
        if (it->second == "false") { target = false; return true; }
        return false;
    };
    if (!parse_bool_param("exec_probes", opts.exec_probes)) {
        return tool_fail(-32602, "Invalid params: exec_probes must be boolean");
    }
    if (!parse_bool_param("include_entropy", opts.run_entropy_scan)) {
        return tool_fail(-32602, "Invalid params: include_entropy must be boolean");
    }
    if (!parse_bool_param("include_antislop", opts.run_anti_slop_scan)) {
        return tool_fail(-32602, "Invalid params: include_antislop must be boolean");
    }
    if (args.has("max_items")) {
        if (!args.has_number("max_items")) {
            return tool_fail(-32602, "Invalid params: max_items must be an integer");
        }
        const double v = args.get_number("max_items", 200.0);
        if (v < 1.0 || v > 1000.0) {
            return tool_fail(-32602, "Invalid params: max_items out of range [1, 1000]");
        }
        opts.max_items = static_cast<std::size_t>(v);
    }

    const cyber::metrology::PlanAuditReport report = cyber::metrology::run_plan_audit(opts);
    std::string rendered = cyber::metrology::render_plan_audit_json(report, opts);
    /* JSON-RPC over stdio is line-delimited: one message per line. The
     * renderer ends its document with a newline, so strip trailing line
     * endings before embedding it in structuredContent (a raw newline would
     * split the response into two frames). */
    while (!rendered.empty() &&
           (rendered.back() == '\n' || rendered.back() == '\r')) {
        rendered.pop_back();
    }
    return read_ok(std::move(rendered));
}

ToolExecResult execute_sheaf_report_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"repo"}, err)) return tool_fail(-32602, err);
    const std::string repo_arg = args.get("repo", ctx.repo_root.empty() ? std::string(".") : ctx.repo_root);
    const std::filesystem::path root = std::filesystem::path(repo_arg).lexically_normal();
    std::error_code ec;
    if (!std::filesystem::is_directory(root, ec)) {
        return read_nodata("repo-missing:" + repo_arg);
    }
    auto is_cpp = [](const std::filesystem::path& p) {
        const std::string ext = p.extension().string();
        return ext == ".h" || ext == ".hpp" || ext == ".hh" || ext == ".hxx" ||
               ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx";
    };
    std::vector<std::filesystem::path> scan_roots;
    if (std::filesystem::is_directory(root / "include", ec)) scan_roots.push_back(root / "include");
    if (std::filesystem::is_directory(root / "src", ec)) scan_roots.push_back(root / "src");
    if (scan_roots.empty()) scan_roots.push_back(root);

    std::vector<std::string> rel_paths;
    constexpr std::size_t kMaxFiles = 2000;
    for (const auto& sr : scan_roots) {
        std::error_code it_ec;
        for (std::filesystem::recursive_directory_iterator it(
                 sr, std::filesystem::directory_options::skip_permission_denied, it_ec),
             end;
             !it_ec && it != end; it.increment(it_ec)) {
            if (rel_paths.size() >= kMaxFiles) break;
            if (!it->is_regular_file(it_ec) || !is_cpp(it->path())) continue;
            const auto rel = std::filesystem::relative(it->path(), root, it_ec);
            if (!it_ec && !rel.empty()) rel_paths.push_back(rel.generic_string());
        }
    }
    std::sort(rel_paths.begin(), rel_paths.end());
    rel_paths.erase(std::unique(rel_paths.begin(), rel_paths.end()), rel_paths.end());

    std::set<std::string> path_set(rel_paths.begin(), rel_paths.end());
    std::vector<std::pair<std::string, std::string>> file_texts;
    std::vector<cyber::kg::InterfaceSymbol> symbols;
    std::vector<std::pair<std::string, std::string>> includes;
    for (const std::string& rel : rel_paths) {
        std::string text;
        if (!read_text_file((root / rel).string(), text)) continue;
        auto parsed = cyber::kg::parse_interface_symbols(text, rel);
        for (auto& sym : parsed) symbols.push_back(std::move(sym));
        std::istringstream iss(text);
        std::string line;
        while (std::getline(iss, line)) {
            const std::size_t inc = line.find("#include");
            if (inc == std::string::npos) continue;
            const std::size_t q1 = line.find('"', inc + 8);
            if (q1 == std::string::npos) continue;
            const std::size_t q2 = line.find('"', q1 + 1);
            if (q2 == std::string::npos || q2 <= q1 + 1) continue;
            const std::string target = line.substr(q1 + 1, q2 - q1 - 1);
            const std::filesystem::path rel_parent = std::filesystem::path(rel).parent_path();
            const std::string candidates[] = {
                (rel_parent / target).lexically_normal().generic_string(),
                (std::filesystem::path("include") / target).lexically_normal().generic_string(),
                (std::filesystem::path("src") / target).lexically_normal().generic_string(),
                std::filesystem::path(target).lexically_normal().generic_string(),
            };
            for (const std::string& cand : candidates) {
                if (path_set.count(cand) != 0) {
                    includes.emplace_back(rel, cand);
                    break;
                }
            }
        }
        file_texts.emplace_back(rel, std::move(text));
    }

    const cyber::kg::WorkspaceAliasIndex aliases =
        cyber::kg::collect_workspace_aliases(file_texts);
    const cyber::kg::InterfaceSheafBuild build =
        cyber::kg::build_interface_sheaf(symbols, includes, aliases);
    cyber::kg::WorkspaceSheaf sheaf(
        build.stalk_dim > 0 ? build.stalk_dim : cyber::kg::kWorkspaceStalkDim);
    (void)sheaf.apply(build.patch);
    const cyber::kg::WorkspaceSheafReport report = sheaf.report();
    const bool euler_verified =
        report.exact &&
        report.rank_d0 <= report.node_coords &&
        report.rank_d0 <= report.edge_coords &&
        report.rank_d1 <= report.face_count &&
        report.dim_h0 == (report.node_coords - report.rank_d0) &&
        report.dim_h1 == ((report.edge_coords - report.rank_d0) - report.rank_d1) &&
        (static_cast<int64_t>(report.dim_h0) - static_cast<int64_t>(report.dim_h1) ==
         static_cast<int64_t>(report.node_coords) - static_cast<int64_t>(report.edge_coords) +
             static_cast<int64_t>(report.rank_d1));

    return read_ok("{\"verdict\":" + jstr(report.exact ? "OK:sheaf-report" : "NODATA:sheaf-inexact") +
                   ",\"repo\":" + jstr(root.string()) +
                   ",\"files_scanned\":" + std::to_string(file_texts.size()) +
                   ",\"symbols\":" + std::to_string(symbols.size()) +
                   ",\"mismatched_symbols\":" + std::to_string(build.mismatched_symbols) +
                   ",\"node_count\":" + std::to_string(report.node_count) +
                   ",\"link_count\":" + std::to_string(report.link_count) +
                   ",\"node_coords\":" + std::to_string(report.node_coords) +
                   ",\"edge_coords\":" + std::to_string(report.edge_coords) +
                   ",\"face_count\":" + std::to_string(report.face_count) +
                   ",\"rank_d0\":" + std::to_string(report.rank_d0) +
                   ",\"rank_d1\":" + std::to_string(report.rank_d1) +
                   ",\"dim_h0\":" + std::to_string(report.dim_h0) +
                   ",\"dim_h1\":" + std::to_string(report.dim_h1) +
                   ",\"broken_cycles\":" + std::to_string(report.broken_cycles.size()) +
                   ",\"exact\":" + (report.exact ? "true" : "false") +
                   ",\"euler_verified\":" + (euler_verified ? "true" : "false") +
                   ",\"nodata_reason\":" + jstr(report.nodata_reason) +
                   ",\"receipt_sha256\":" + jstr(report.receipt_sha256) + "}");
}

ToolExecResult execute_governor_status_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {"db"}, err)) return tool_fail(-32602, err);
    const std::string db_path = args.get("db");
    std::error_code ec;
    const std::string db_status =
        db_path.empty()
            ? std::string("NODATA:db-not-specified")
            : (std::filesystem::exists(db_path, ec) ? std::string("present")
                                                    : std::string("NODATA:db-absent"));
    const bool frozen = cyber::control::homeostasis_frozen_from_env();
    cyber::control::PiConfig pi_cfg{};
    cyber::control::FastPiController fast(pi_cfg);
    cyber::control::ConservativePresetBandit bandit(
        {{"baseline", pi_cfg.kp, pi_cfg.ki, true}});
    cyber::control::QualityDiversityArchive qd(8);
    cyber::control::HomeostaticGovernor gov(std::move(fast), std::move(bandit), std::move(qd));
    const cyber::control::MeasurementGateVerdict gate =
        cyber::control::evaluate_measurement_gate(gov.fast().measurement_receipts());
    const cyber::control::HomeostasisConfig h_cfg{};

    std::ostringstream oss;
    oss << "{\"verdict\":\"OK:governor-status\""
        << ",\"frozen_env\":" << (frozen ? "true" : "false")
        << ",\"db_path\":" << jstr(db_path)
        << ",\"db_status\":" << jstr(db_status)
        << ",\"pi_config\":{\"enabled\":" << (gov.fast().config().enabled ? "true" : "false")
        << ",\"kp\":" << gov.fast().config().kp
        << ",\"ki\":" << gov.fast().config().ki
        << ",\"dt\":" << gov.fast().config().dt
        << ",\"u_min\":" << gov.fast().config().u_min
        << ",\"u_max\":" << gov.fast().config().u_max
        << ",\"u_base\":" << gov.fast().config().u_base
        << ",\"slew_max\":" << gov.fast().config().slew_max
        << ",\"deadband\":" << gov.fast().config().deadband << "}"
        << ",\"homeostasis_config\":{\"enabled\":" << (h_cfg.enabled ? "true" : "false")
        << ",\"gain\":" << h_cfg.gain
        << ",\"deadband\":" << h_cfg.deadband
        << ",\"target_failure_rate\":" << h_cfg.target_failure_rate
        << ",\"window\":" << h_cfg.window << "}"
        << ",\"measurement_gate\":{\"tuning_enabled\":" << (gate.tuning_enabled ? "true" : "false")
        << ",\"missing_count\":" << gate.missing.size()
        << ",\"reason\":" << jstr(gate.reason) << "}"
        << ",\"bandit\":{\"preset_count\":" << gov.bandit().preset_count()
        << ",\"last_refusal\":" << jstr(gov.bandit().last_refusal()) << "}"
        << ",\"qd_archive\":{\"cells_per_axis\":" << gov.archive().cells_per_axis()
        << ",\"occupied_cells\":" << gov.archive().occupied_cells() << "}}";
    return read_ok(oss.str());
}

ToolExecResult execute_provider_matrix_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"db", "config"}, err)) return tool_fail(-32602, err);
    const std::string db_path = args.get("db");
    const std::string config_path =
        args.get("config", (std::filesystem::path(ctx.repo_root.empty() ? "." : ctx.repo_root) /
                            "config" / "providers.toml")
                               .string());

    cyber::fleet::CapabilityMatrix matrix;
    std::string load_err;
    if (!db_path.empty() && cyber::fleet::load_capability_matrix(db_path, &matrix, &load_err)) {
        return read_ok("{\"verdict\":\"OK:provider-matrix\",\"source\":\"persisted\",\"matrix\":" +
                       matrix.to_json() + "}");
    }
    cyber::fleet::ProviderRegistry registry;
    std::string reg_err;
    if (registry.load(config_path, &reg_err)) {
        const auto m = registry.capability_matrix();
        return read_ok("{\"verdict\":\"OK:provider-matrix\",\"source\":\"config\",\"config\":" +
                       jstr(config_path) + ",\"matrix\":" + m.to_json() + "}");
    }
    return read_nodata(reg_err.empty() ? (load_err.empty() ? "provider-matrix-unavailable" : load_err)
                                       : reg_err);
}

ToolExecResult execute_mathlab_canary_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {}, err)) return tool_fail(-32602, err);
    const bool planner_ok = cyber::frontier::frontier_planner_canary();
    const bool avx2_avail = cyber::frontier::temper_avx2_available();

    cyber::frontier::TemperModel model;
    cyber::frontier::temper_model_init(model, 4);
    const uint64_t b01[1] = {0b0011ULL};
    const uint64_t b12[1] = {0b0110ULL};
    const uint64_t b23[1] = {0b1100ULL};
    const uint64_t h0[1]  = {0b0001ULL};
    const bool model_ok =
        cyber::frontier::temper_add_clause(model, b01, 1, 0) &&
        cyber::frontier::temper_add_clause(model, b12, 1, 0) &&
        cyber::frontier::temper_add_clause(model, b23, 1, 0) &&
        cyber::frontier::temper_add_clause(model, h0, 1, 0) &&
        cyber::frontier::temper_model_finalize(model);
    const uint64_t probe_spins[1] = {0b0101ULL};
    const int64_t e_scalar = model_ok ? cyber::frontier::temper_energy_scalar(model, probe_spins) : -1;
    const int64_t e_avx2   = model_ok ? cyber::frontier::temper_energy_avx2(model, probe_spins) : -2;
    const bool parity_ok = model_ok && (e_scalar == e_avx2);

    cyber::frontier::TemperParams params;
    params.num_replicas = 4;
    params.t_min = 0.25;
    params.t_max = 4.0;
    params.sweeps = 32;
    params.seed = 42;
    const cyber::frontier::TemperResult temper =
        model_ok ? cyber::frontier::temper_run(model, params) : cyber::frontier::TemperResult{};
    const bool temper_ok = temper.ok && temper.receipt_sha256.size() == 64;
    const bool overall_ok = planner_ok && parity_ok && temper_ok;

    return read_ok("{\"verdict\":" + jstr(overall_ok ? "OK:mathlab-canary" : "FAIL:mathlab-canary") +
                   ",\"ok\":" + (overall_ok ? "true" : "false") +
                   ",\"planner_canary\":" + (planner_ok ? "true" : "false") +
                   ",\"temper_avx2_available\":" + (avx2_avail ? "true" : "false") +
                   ",\"temper_ok\":" + (temper_ok ? "true" : "false") +
                   ",\"energy_parity_ok\":" + (parity_ok ? "true" : "false") +
                   ",\"temper_best_energy\":" + std::to_string(temper.best_energy) +
                   ",\"temper_receipt_sha256\":" + jstr(temper.receipt_sha256) +
                   ",\"temper_detail\":" + jstr(temper.detail) + "}");
}

struct McpBridgeWal {
    cyber::storage::FrontierWalStore wal;
    bool        opened = false;
    std::string status = "not-configured";
};

void open_mcp_bridge_wal(const std::string& db_path, McpBridgeWal& out) {
    if (db_path.empty()) {
        out.status = "not-configured";
        return;
    }
    std::string werr;
    if (out.wal.open(db_path, false, &werr)) {
        out.opened = true;
        out.status = "open";
    } else {
        out.status = werr.empty() ? "NODATA:wal-open-failed" : werr;
    }
}

ToolExecResult execute_bridge_status_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"preferred_tier", "model_id", "lib_path", "server_embeddings",
                         "db"},
                        err)) {
        return tool_fail(-32602, err);
    }
    std::string tier_s = "A";
    std::string model_id;
    std::string lib_path;
    std::string db_path;
    bool server_emb = false;
    if (!string_arg(args, "preferred_tier", tier_s, false, err, 1, 1) ||
        !string_arg(args, "model_id", model_id, false, err, 0, 256) ||
        !string_arg(args, "lib_path", lib_path, false, err, 0, 512) ||
        !string_arg(args, "db", db_path, false, err, 0, 512) ||
        !bool_arg(args, "server_embeddings", server_emb, err)) {
        return tool_fail(-32602, err);
    }
    cyber::control::DlLlamaApi api;
    const bool loaded = api.load(lib_path);
    cyber::control::BridgeExecutor exec(&api);
    cyber::control::BridgeRequest req;
    req.preferred_tier = (tier_s == "B") ? cyber::control::BridgeTier::TierBGraybox
                       : (tier_s == "C") ? cyber::control::BridgeTier::TierCBlackbox
                                         : cyber::control::BridgeTier::TierAWhitebox;
    req.model_id = model_id;
    req.server_supports_embeddings = server_emb;
    const cyber::control::BridgeCapabilities caps = exec.resolve(req);

    std::string wal_status = "NODATA:frontier-db-not-provided";
    std::string cals_json = "[]";
    if (!db_path.empty()) {
        std::error_code ec;
        if (!std::filesystem::exists(db_path, ec) || ec) {
            wal_status = "NODATA:frontier-db-absent:" + db_path;
        } else {
            cyber::storage::FrontierWalStore wal;
            std::string werr;
            if (wal.open(db_path, true, &werr)) {
                const auto cals = wal.list_bridge_calibrations(&werr);
                wal_status = werr.empty() ? "OK" : werr;
                std::ostringstream cj;
                cj << "[";
                for (size_t i = 0; i < cals.size(); ++i) {
                    if (i) cj << ",";
                    cj << "{\"bridge_id\":" << jstr(cals[i].bridge_id)
                       << ",\"tier\":" << jstr(cals[i].tier)
                       << ",\"geometry\":" << jstr(cals[i].geometry_kind)
                       << ",\"d_src\":" << cals[i].d_src
                       << ",\"d_dst\":" << cals[i].d_dst
                       << ",\"n_anchors\":" << cals[i].n_anchors
                       << ",\"calibration_sha256\":"
                       << jstr(cals[i].calibration_sha256) << "}";
                }
                cj << "]";
                cals_json = cj.str();
            } else {
                wal_status = werr.empty() ? "NODATA:wal-open-failed" : werr;
            }
        }
    }
    return read_ok("{\"verdict\":\"OK:bridge-status\",\"libllama_loaded\":" +
                   std::string(loaded ? "true" : "false") +
                   ",\"libllama_error\":" + jstr(loaded ? "" : api.error()) +
                   ",\"capabilities\":" + exec.describe_json(caps) +
                   ",\"wal_status\":" + jstr(wal_status) +
                   ",\"calibrations\":" + cals_json + "}");
}

ToolExecResult execute_bridge_calibrate_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"n_anchors", "dim", "whiten_ridge", "bridge_id", "seed", "db"},
                        err)) {
        return tool_fail(-32602, err);
    }
    long long n_anchors = 16;
    long long dim = 4;
    long long seed = 42;
    double whiten_ridge = 0.0;
    std::string bridge_id = "mcp_procrustes";
    std::string db_path;
    if (!integer_arg(args, "n_anchors", n_anchors, 16, 256, err) ||
        !integer_arg(args, "dim", dim, 2, 64, err) ||
        !number_arg(args, "whiten_ridge", whiten_ridge, 0.0, 100.0, err) ||
        !string_arg(args, "bridge_id", bridge_id, false, err, 0, 128) ||
        !string_arg(args, "db", db_path, false, err, 0, 512) ||
        !integer_arg(args, "seed", seed, 0, 1000000000LL, err)) {
        return tool_fail(-32602, err);
    }
    const uint32_t na = static_cast<uint32_t>(n_anchors);
    const uint32_t d = static_cast<uint32_t>(dim);
    std::vector<double> src(static_cast<size_t>(na) * d);
    std::vector<double> dst(static_cast<size_t>(na) * d);
    uint64_t rng = static_cast<uint64_t>(seed) ^ 0x9E3779B97F4A7C15ULL;
    auto next_u = [&]() -> double {
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        return (static_cast<double>(rng >> 11) * 0x1.0p-53) * 2.0 - 1.0;
    };
    for (uint32_t i = 0; i < na; ++i) {
        for (uint32_t j = 0; j < d; ++j) {
            const double v = next_u();
            src[static_cast<size_t>(i) * d + j] = v;
            /* Orthogonal adjacent-pair sign-flip rotation + slight scale for calibration. */
            const uint32_t pj = (j ^ 1u) < d ? (j ^ 1u) : j;
            dst[static_cast<size_t>(i) * d + pj] = (j & 1u) ? -1.1 * v : 1.1 * v;
        }
    }
    const cyber::bridge::BridgeTransform bt = cyber::bridge::fit_procrustes_bridge(
        src.data(), dst.data(), na, d, d, whiten_ridge, bridge_id, "src_space", "dst_space");
    if (!bt.ok) return read_nodata(bt.nodata_reason);
    std::string seal_reason;
    const bool seal_ok = cyber::bridge::verify_bridge_seal(bt, &seal_reason);
    const std::string json_rt = cyber::bridge::serialize_bridge_json(bt);

    std::string wal_status = "not-configured";
    if (seal_ok && !db_path.empty()) {
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        if (!wal.open(db_path, false, &werr)) {
            wal_status = werr.empty() ? "NODATA:wal-open-failed" : werr;
        } else {
            cyber::storage::BridgeCalibrationRow row;
            row.bridge_id = bt.bridge_id;
            row.tier = cyber::bridge::to_string(bt.tier);
            row.geometry_kind = cyber::bridge::to_string(bt.geometry);
            row.source_space_id = bt.src_model_id;
            row.target_model_id = bt.dst_model_id;
            row.d_src = static_cast<int64_t>(bt.d_src);
            row.d_dst = static_cast<int64_t>(bt.d_dst);
            row.n_anchors = static_cast<int64_t>(bt.anchor_count);
            row.target_radius_mean = bt.envelope.target_rms;
            row.calibration_sha256 = bt.calibration_sha256;
            row.weights_json = json_rt;
            row.created_ts_ns = static_cast<int64_t>(cyber::core::now_ns());
            wal_status = wal.upsert_bridge_calibration(row, &werr)
                             ? std::string("persisted")
                             : ("NODATA:wal-write-failed:" + werr);
        }
    }
    std::ostringstream oss;
    oss << "{\"verdict\":\"OK:bridge-calibrate\",\"bridge_id\":" << jstr(bt.bridge_id)
        << ",\"n_anchors\":" << bt.anchor_count
        << ",\"dim\":" << bt.d_dst
        << ",\"global_scale\":" << bt.global_scale
        << ",\"fit_residual\":" << bt.fit_residual
        << ",\"seal_ok\":" << (seal_ok ? "true" : "false")
        << ",\"calibration_sha256\":" << jstr(bt.calibration_sha256)
        << ",\"serialized_bytes\":" << json_rt.size()
        << ",\"wal_status\":" << jstr(wal_status) << "}";
    return read_ok(oss.str());
}

ToolExecResult execute_bridge_certify_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"bridge_id", "producer_plane", "judge_plane", "n_samples", "db"},
                        err)) {
        return tool_fail(-32602, err);
    }
    std::string bridge_id;
    std::string producer_plane;
    std::string judge_plane;
    std::string db_path;
    long long n_samples = 16;
    if (!string_arg(args, "bridge_id", bridge_id, true, err, 1, 128) ||
        !string_arg(args, "producer_plane", producer_plane, true, err, 1, 128) ||
        !string_arg(args, "judge_plane", judge_plane, true, err, 1, 128) ||
        !string_arg(args, "db", db_path, false, err, 0, 512) ||
        !integer_arg(args, "n_samples", n_samples, 1, 128, err)) {
        return tool_fail(-32602, err);
    }
    cyber::metrology::BridgeEvalRequest req;
    req.bridge_id = bridge_id;
    req.producer_plane = producer_plane;
    req.judge_plane = judge_plane;
    req.n_samples = static_cast<uint32_t>(n_samples);
    McpBridgeWal wal;
    open_mcp_bridge_wal(db_path, wal);
    const int64_t ts_ns = static_cast<int64_t>(cyber::core::now_ns());
    const auto outcome = cyber::metrology::bridge_verify_and_persist(
        req, wal.opened ? &wal.wal : nullptr, ts_ns);
    const std::string wal_status =
        (db_path.empty() || wal.opened) ? outcome.wal.status : wal.status;
    const auto& r = outcome.receipt;
    return read_ok("{\"verdict\":" + jstr(r.verdict) +
                   ",\"bridge_id\":" + jstr(r.bridge_id) +
                   ",\"producer_plane\":" + jstr(r.producer_plane) +
                   ",\"judge_plane\":" + jstr(r.judge_plane) +
                   ",\"gates_count\":" + std::to_string(r.gates.size()) +
                   ",\"matched_controls\":" + std::to_string(r.matched_controls.size()) +
                   ",\"receipt_sha256\":" + jstr(r.receipt_sha256) +
                   ",\"wal_status\":" + jstr(wal_status) +
                   ",\"chain_sha256\":" + jstr(outcome.wal.chain_sha256) + "}");
}

ToolExecResult execute_bridge_verify_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"bridge_id", "producer_plane", "judge_plane", "n_samples",
                         "task_class", "bridge_cal_sha256", "task_sha256", "control_id",
                         "input_path", "db"},
                        err)) {
        return tool_fail(-32602, err);
    }
    cyber::metrology::BridgeEvalRequest req;
    long long n_samples = 20;
    req.producer_plane = "L4_LATENT_BUS";
    req.judge_plane = "L5_TRUST_VERIFIER";
    std::string db_path;
    if (!string_arg(args, "bridge_id", req.bridge_id, false, err, 1, 128) ||
        !string_arg(args, "producer_plane", req.producer_plane, false, err, 1, 128) ||
        !string_arg(args, "judge_plane", req.judge_plane, false, err, 1, 128) ||
        !integer_arg(args, "n_samples", n_samples, 1, 128, err) ||
        !string_arg(args, "task_class", req.task_class, false, err, 0, 64) ||
        !string_arg(args, "bridge_cal_sha256", req.bridge_cal_sha256, false, err, 0, 128) ||
        !string_arg(args, "task_sha256", req.task_sha256, false, err, 0, 128) ||
        !string_arg(args, "control_id", req.control_id, false, err, 0, 32) ||
        !string_arg(args, "input_path", req.input_path, false, err, 0, 512) ||
        !string_arg(args, "db", db_path, false, err, 0, 512)) {
        return tool_fail(-32602, err);
    }
    req.n_samples = static_cast<uint32_t>(n_samples);
    McpBridgeWal wal;
    open_mcp_bridge_wal(db_path, wal);
    const int64_t ts_ns = static_cast<int64_t>(cyber::core::now_ns());
    const auto outcome = cyber::metrology::bridge_verify_and_persist(
        req, wal.opened ? &wal.wal : nullptr, ts_ns);
    const std::string wal_status =
        (db_path.empty() || wal.opened) ? outcome.wal.status : wal.status;
    const auto& r = outcome.receipt;
    std::string out = r.canonical_json;
    if (!out.empty() && out.back() == '}') {
        out.pop_back();
        out += ",\"receipt_sha256\":" + jstr(r.receipt_sha256);
        out += ",\"wal_status\":" + jstr(wal_status);
        if (!outcome.wal.chain_sha256.empty()) {
            out += ",\"chain_sha256\":" + jstr(outcome.wal.chain_sha256);
        }
        out.push_back('}');
    } else {
        out = "{\"verdict\":" + jstr(r.verdict) +
              ",\"receipt_sha256\":" + jstr(r.receipt_sha256) +
              ",\"wal_status\":" + jstr(wal_status) + "}";
    }
    return read_ok(out);
}

ToolExecResult execute_bridge_infer_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"bridge_id", "producer_plane", "judge_plane", "task_class",
                         "bridge_cal_sha256", "task_sha256", "control_id", "input_path",
                         "claim_json", "db"},
                        err)) {
        return tool_fail(-32602, err);
    }
    cyber::metrology::BridgeInferRequest req;
    std::string db_path;
    if (!string_arg(args, "bridge_id", req.bridge_id, false, err, 0, 128) ||
        !string_arg(args, "producer_plane", req.producer_plane, false, err, 0, 128) ||
        !string_arg(args, "judge_plane", req.judge_plane, false, err, 0, 128) ||
        !string_arg(args, "task_class", req.task_class, false, err, 0, 64) ||
        !string_arg(args, "bridge_cal_sha256", req.bridge_cal_sha256, false, err, 0, 128) ||
        !string_arg(args, "task_sha256", req.task_sha256, false, err, 0, 128) ||
        !string_arg(args, "control_id", req.control_id, false, err, 0, 32) ||
        !string_arg(args, "input_path", req.input_path, false, err, 0, 512) ||
        !string_arg(args, "claim_json", req.claim_json, false, err, 0, 4096) ||
        !string_arg(args, "db", db_path, false, err, 0, 512)) {
        return tool_fail(-32602, err);
    }
    McpBridgeWal wal;
    open_mcp_bridge_wal(db_path, wal);
    const int64_t ts_ns = static_cast<int64_t>(cyber::core::now_ns());
    const auto outcome = cyber::metrology::bridge_infer_and_persist(
        req, wal.opened ? &wal.wal : nullptr, ts_ns);
    const std::string wal_status =
        (db_path.empty() || wal.opened) ? outcome.wal.status : wal.status;

    cyber::control::DlLlamaApi llama;
    const bool llama_ok = llama.load();
    cyber::control::BridgeExecutor exec(llama_ok ? &llama : nullptr);
    cyber::control::BridgeRequest breq;
    breq.preferred_tier = cyber::control::BridgeTier::TierAWhitebox;
    breq.model_id.clear();
    const auto caps = exec.resolve(breq);
    const char* tier_label = "TIER_C_BLACKBOX";
    switch (caps.tier) {
        case cyber::control::BridgeTier::TierAWhitebox: tier_label = "TIER_A_WHITEBOX"; break;
        case cyber::control::BridgeTier::TierBGraybox:  tier_label = "TIER_B_GRAYBOX"; break;
        case cyber::control::BridgeTier::TierCBlackbox: tier_label = "TIER_C_BLACKBOX"; break;
    }
    std::ostringstream oss;
    oss << "{\"verdict\":" << jstr(outcome.receipt.verdict)
        << ",\"bridge_id\":" << jstr(outcome.receipt.bridge_id)
        << ",\"encoding_ok\":" << (outcome.encoding_ok ? "true" : "false")
        << ",\"encoding_sha256\":" << jstr(outcome.encoding_sha256)
        << ",\"physics_verdict\":" << jstr(outcome.physics_verdict)
        << ",\"physics_post_drift\":" << outcome.physics_post_drift
        << ",\"physics_accepted\":" << (outcome.physics_accepted ? "true" : "false")
        << ",\"math_verdict\":" << jstr(outcome.math_verdict)
        << ",\"math_accepted\":" << (outcome.math_accepted ? "true" : "false")
        << ",\"resolved_tier\":" << jstr(tier_label)
        << ",\"downgrade_reason\":" << jstr(caps.downgrade_reason)
        << ",\"receipt_sha256\":" << jstr(outcome.receipt.receipt_sha256)
        << ",\"wal_status\":" << jstr(wal_status)
        << ",\"chain_sha256\":" << jstr(outcome.wal.chain_sha256) << "}";
    return read_ok(oss.str());
}

ToolExecResult execute_bridge_verify_writeback_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"domain", "claim_json", "producer_plane", "target_energy", "x", "y",
                         "enable_projection"},
                        err)) {
        return tool_fail(-32602, err);
    }
    std::string domain;
    std::string claim_json;
    std::string producer_plane = "model_leaf";
    double target_energy = 1.0;
    double x = 1.0;
    double y = 0.0;
    bool enable_proj = true;
    if (!string_arg(args, "domain", domain, true, err, 1, 16) ||
        !string_arg(args, "claim_json", claim_json, false, err, 0, 4096) ||
        !string_arg(args, "producer_plane", producer_plane, false, err, 0, 128) ||
        !number_arg(args, "target_energy", target_energy, -1e9, 1e9, err) ||
        !number_arg(args, "x", x, -1e6, 1e6, err) ||
        !number_arg(args, "y", y, -1e6, 1e6, err) ||
        !bool_arg(args, "enable_projection", enable_proj, err)) {
        return tool_fail(-32602, err);
    }
    if (domain == "physics") {
        cyber::bridge::PhysicsWritebackRequest req;
        req.producer_plane = producer_plane;
        req.proposed_state = {x, y};
        req.enable_adaptive_projection = enable_proj;
        cyber::bridge::InvariantSpec inv;
        inv.name = "energy";
        inv.kind = cyber::bridge::InvariantSpec::Kind::Quadratic;
        inv.weights = {1.0, 1.0};
        inv.target_value = target_energy;
        inv.tolerance = 1e-12;
        req.invariants.push_back(std::move(inv));
        const cyber::bridge::PhysicsWritebackVerdict v =
            cyber::bridge::verify_physics_writeback(req);
        std::ostringstream oss;
        oss << "{\"verdict\":" << jstr(v.verdict)
            << ",\"accepted\":" << (v.accepted ? "true" : "false")
            << ",\"reason\":" << jstr(v.reason)
            << ",\"pre_drift\":" << v.pre_projection_max_drift
            << ",\"post_drift\":" << v.post_projection_max_drift
            << ",\"projection_l2_shift\":" << v.projection_l2_shift
            << ",\"verdict_sha256\":" << jstr(v.verdict_sha256) << "}";
        return read_ok(oss.str());
    }
    if (domain == "math") {
        cyber::bridge::MathWritebackRequest req;
        req.producer_plane = producer_plane;
        req.claim_json = claim_json.empty() ? std::string("2+2==4") : claim_json;
        const cyber::bridge::MathWritebackVerdict v = cyber::bridge::verify_math_writeback(req);
        return read_ok("{\"verdict\":" + jstr(v.verdict) +
                       ",\"accepted\":" + (v.accepted ? "true" : "false") +
                       ",\"reason\":" + jstr(v.reason) +
                       ",\"lhs_exact\":" + jstr(v.lhs_exact) +
                       ",\"rhs_exact\":" + jstr(v.rhs_exact) +
                       ",\"counterexample\":" + jstr(v.counterexample_witness) +
                       ",\"verdict_sha256\":" + jstr(v.verdict_sha256) + "}");
    }
    return tool_fail(-32602, "Invalid params: domain must be 'physics' or 'math'");
}

ToolExecResult execute_workflow_run_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {"id", "prompt", "alpha"}, err)) return tool_fail(-32602, err);
    std::string id_s;
    std::string prompt = "mcp workflow check";
    double alpha = 0.05;
    if (!string_arg(args, "id", id_s, true, err, 4, 8) ||
        !string_arg(args, "prompt", prompt, false, err, 0, 2048) ||
        !number_arg(args, "alpha", alpha, 0.001, 0.5, err)) {
        return tool_fail(-32602, err);
    }
    const auto parsed_id = cyber::workflow::parse_workflow_id(id_s);
    if (!parsed_id) return tool_fail(-32602, "Invalid params: unknown workflow id " + id_s);

    cyber::workflow::WorkflowRequest req;
    req.id = *parsed_id;
    switch (*parsed_id) {
        case cyber::workflow::WorkflowId::W01_EpistemicSynthesis:
            req.w01.query = prompt;
            req.w01.claims.push_back({"verified-anchor", true, "sha:mcp", false});
            req.w01.synthesize = [](std::string_view q, const std::vector<std::string>& ev) {
                return std::string(q) + " [evidence=" + std::to_string(ev.size()) + "]";
            };
            break;
        case cyber::workflow::WorkflowId::W02_PostStateContractBuild:
            req.w02.contract.expected_files = {"out.txt"};
            req.w02.execute_build = []() {
                cyber::workflow::PostStateObserved obs;
                obs.build_ok = true;
                obs.actual_files = {"out.txt"};
                return obs;
            };
            break;
        case cyber::workflow::WorkflowId::W03_PdrRtv:
            req.w03.prompt = prompt;
            req.w03.num_branches = 2;
            req.w03.generate = [](size_t b, std::string_view p) {
                return std::string(p) + ":b" + std::to_string(b);
            };
            req.w03.distill = [](const std::vector<std::string>& cs) {
                return cs.empty() ? std::string() : cs.front();
            };
            req.w03.refine = [](std::string_view, std::string_view d) { return std::string(d); };
            req.w03.score_vote = [](std::string_view a, std::string_view b) {
                return a < b ? -1 : (a > b ? 1 : 0);
            };
            break;
        case cyber::workflow::WorkflowId::W04_VeriHarnessDisagreement:
            req.w04.claims = {{"peerA", "claim-a"}, {"peerB", "claim-b"}};
            req.w04.judge = [](std::string_view) { return std::string("claim-a"); };
            req.w04.challenge = [](std::string_view) { return std::string("claim-a"); };
            break;
        case cyber::workflow::WorkflowId::W05_SpeculativeCascade:
            req.w05.prompt = prompt;
            req.w05.local_attempt = [](std::string_view) {
                return cyber::workflow::CascadeAttempt{true, 0.9, "local-ok"};
            };
            req.w05.cloud_attempt = [](std::string_view) {
                return cyber::workflow::CascadeAttempt{true, 0.95, "cloud-ok"};
            };
            break;
        case cyber::workflow::WorkflowId::W06_CounterfactualBisect:
            req.w06.revisions = {"r0", "r1", "r2"};
            req.w06.predicate = [](std::string_view r) { return r == "r0"; };
            req.w06.counterfactual_check = [](std::string_view r) { return r == "r1"; };
            break;
        case cyber::workflow::WorkflowId::W07_SkillCompilation:
            req.w07.skill_id = "mcp_skill";
            req.w07.trace_steps = {"step1", "step2"};
            req.w07.rights_cleared = true;
            req.w07.producer_id = "producer";
            req.w07.judge_id = "judge";
            req.w07.holdout_passed = 1;
            req.w07.holdout_total = 1;
            req.w07.compile = [](const std::vector<std::string>&) { return std::string("compiled"); };
            break;
        case cyber::workflow::WorkflowId::W08_GrammarFastPathShield:
            req.w08.prompt = prompt;
            req.w08.grammar_id = "json";
            req.w08.generate_constrained = [](std::string_view, std::string_view) {
                return std::string("{\"ok\":true}");
            };
            req.w08.fortress_scan = [](std::string_view) {
                return cyber::workflow::FortressGateVerdict{false, 0, "clean"};
            };
            break;
        case cyber::workflow::WorkflowId::W09_SequentialEdflEarlyStop:
            req.w09.alpha = alpha;
            req.w09.null_mean = 0.5;
            req.w09.samples = {1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0};
            break;
        case cyber::workflow::WorkflowId::W10_CorrelatedVerifierCascade:
            req.w10.plane_error_rates = {0.1, 0.1};
            req.w10.corr_matrix = {{1.0, 0.2}, {0.2, 1.0}};
            break;
        case cyber::workflow::WorkflowId::W11_MinionsPrivateFilter:
            req.w11.task_prompt = prompt;
            req.w11.private_chunks = {{"c0", "private payload example body", {"SECRET_TOK"}}};
            req.w11.cloud_plan = [](std::string_view) { return std::vector<std::string>{"summarize"}; };
            req.w11.local_filter = [](std::string_view, const cyber::workflow::PrivateChunk&) {
                return std::string("sanitized count=1");
            };
            req.w11.cloud_aggregate = [](std::string_view, const std::vector<std::string>& s) {
                return s.empty() ? std::string() : s.front();
            };
            break;
    }
    const cyber::workflow::WorkflowReceipt r = cyber::workflow::dispatch_workflow(req);
    return read_ok("{\"workflow_code\":" + jstr(r.workflow_code) +
                   ",\"ok\":" + (r.ok ? "true" : "false") +
                   ",\"verdict\":" + jstr(r.verdict) +
                   ",\"summary\":" + jstr(r.summary) +
                   ",\"receipt_sha256\":" + jstr(r.receipt_sha256) + "}");
}

ToolExecResult execute_forage_preview_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {"task", "budget", "wta_top_k", "db"}, err)) {
        return tool_fail(-32602, err);
    }
    std::string task;
    std::string db_path;
    long long budget = 2048;
    long long wta_top_k = 4;
    if (!string_arg(args, "task", task, true, err, 1, 1024) ||
        !integer_arg(args, "budget", budget, 1, 100000, err) ||
        !integer_arg(args, "wta_top_k", wta_top_k, 1, 32, err) ||
        !string_arg(args, "db", db_path, false, err, 0, 512)) {
        return tool_fail(-32602, err);
    }
    cyber::context::SynapseGraph sg;
    std::string source_mode = "default-seed";
    if (!db_path.empty() && std::filesystem::exists(db_path)) {
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        if (wal.open(db_path, true, &werr)) {
            const auto edges = wal.load_synapse_edges(0, 512, &werr);
            for (const auto& e : edges) {
                sg.add_edge({e.src, e.dst, e.weight,
                             static_cast<uint64_t>(std::max<int64_t>(0, e.t_valid_from)),
                             static_cast<uint64_t>(std::max<int64_t>(0, e.t_valid_to)),
                             static_cast<uint64_t>(std::max<int64_t>(0, e.t_ingested))});
            }
            if (!edges.empty()) source_mode = "frontier-wal";
        }
    }
    const auto ids = cyber::context::task_identifiers(task);
    if (sg.edge_count() == 0 && ids.size() >= 1) {
        sg.add_edge({ids.front(), "context:" + ids.front(), 1.0, 0, 0, 0});
    }
    cyber::context::SynapseOptions sopts;
    sopts.wta_top_k = static_cast<uint32_t>(wta_top_k);
    const auto srep = sg.spread_activation(ids.empty() ? std::vector<std::string>{task} : ids, sopts);

    std::vector<cyber::context::ForageSource> cands;
    for (const auto& act : srep.ranked) {
        cyber::context::ForageSource src;
        src.id = act.node;
        src.text = "activated node=" + act.node + " score=" + std::to_string(act.activation);
        src.identifiers = ids;
        src.tags = {act.inhibited ? "inhibited" : "winner"};
        src.available = !act.inhibited;
        cands.push_back(std::move(src));
    }
    cyber::context::ForageOptions fopts;
    fopts.budget = static_cast<uint64_t>(budget);
    const cyber::context::ForageResult fres = cyber::context::forage_context(task, std::move(cands), fopts);
    return read_ok("{\"verdict\":" + jstr(fres.ok() ? "OK:forage-preview" : fres.nodata) +
                   ",\"source\":" + jstr(source_mode) +
                   ",\"synapse_edges\":" + std::to_string(sg.edge_count()) +
                   ",\"synapse_ranked\":" + std::to_string(srep.ranked.size()) +
                   ",\"nodes_inhibited\":" + std::to_string(srep.nodes_inhibited) +
                   ",\"selected_count\":" + std::to_string(fres.receipt.selected.size()) +
                   ",\"total_cost\":" + std::to_string(fres.receipt.total_cost) +
                   ",\"receipt_sha256\":" + jstr(fres.receipt.sha256) + "}");
}

ToolExecResult execute_belief_query_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"subject", "db", "at_time", "limit"}, err)) {
        return tool_fail(-32602, err);
    }
    std::string subject;
    std::string db_path;
    long long at_time = 0;
    long long limit = 32;
    if (!string_arg(args, "subject", subject, true, err, 1, 256) ||
        !string_arg(args, "db", db_path, false, err, 0, 512) ||
        !integer_arg(args, "at_time", at_time, 0, 9000000000000000000LL, err) ||
        !integer_arg(args, "limit", limit, 1, 256, err)) {
        return tool_fail(-32602, err);
    }
    if (db_path.empty()) {
        const std::filesystem::path base_ctrl =
            std::filesystem::path(ctx.repo_root.empty() ? "." : ctx.repo_root) / "build" /
            "cyberd_control.db";
        db_path = cyber::storage::derive_frontier_db_path(base_ctrl.string());
    }
    if (!std::filesystem::exists(db_path)) return read_nodata("frontier-db-absent:" + db_path);
    cyber::storage::FrontierWalStore wal;
    std::string werr;
    if (!wal.open(db_path, true, &werr)) return read_nodata(werr);
    const auto rows = wal.query_beliefs(subject, at_time, static_cast<size_t>(limit), &werr);
    if (!werr.empty()) return read_nodata(werr);
    std::ostringstream oss;
    oss << "{\"verdict\":\"OK:belief-query\",\"db\":" << jstr(db_path)
        << ",\"subject\":" << jstr(subject)
        << ",\"count\":" << rows.size() << ",\"beliefs\":[";
    for (size_t i = 0; i < rows.size(); ++i) {
        if (i > 0) oss << ',';
        oss << "{\"subject\":" << jstr(rows[i].subject)
            << ",\"predicate\":" << jstr(rows[i].predicate)
            << ",\"object\":" << jstr(rows[i].object_val)
            << ",\"status\":" << jstr(rows[i].status)
            << ",\"evidence_sha\":" << jstr(rows[i].evidence_sha) << "}";
    }
    oss << "]}";
    return read_ok(oss.str());
}

ToolExecResult execute_observation_fetch_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"chunk_id", "db"}, err)) return tool_fail(-32602, err);
    std::string chunk_id;
    std::string db_path;
    if (!string_arg(args, "chunk_id", chunk_id, true, err, 1, 256) ||
        !string_arg(args, "db", db_path, false, err, 0, 512)) {
        return tool_fail(-32602, err);
    }
    if (db_path.empty()) {
        const std::filesystem::path base_ctrl =
            std::filesystem::path(ctx.repo_root.empty() ? "." : ctx.repo_root) / "build" /
            "cyberd_control.db";
        db_path = cyber::storage::derive_frontier_db_path(base_ctrl.string());
    }
    if (!std::filesystem::exists(db_path)) return read_nodata("frontier-db-absent:" + db_path);
    cyber::storage::FrontierWalStore wal;
    std::string werr;
    if (!wal.open(db_path, true, &werr)) return read_nodata(werr);
    const auto row = wal.get_masked_observation(chunk_id, &werr);
    if (!row) return read_nodata("observation-not-found:" + chunk_id);
    return read_ok("{\"verdict\":\"OK:observation-fetch\",\"chunk_id\":" + jstr(row->chunk_id) +
                   ",\"sha256\":" + jstr(row->sha256) +
                   ",\"byte_len\":" + std::to_string(row->byte_len) +
                   ",\"raw_text\":" + jstr(row->raw_text) + "}");
}

ToolExecResult execute_energy_verify_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"candidate_text", "required_token", "forbidden_token", "max_bytes",
                         "verifier_enabled"},
                        err)) {
        return tool_fail(-32602, err);
    }
    std::string text;
    std::string req_tok;
    std::string forbid_tok;
    long long max_bytes = 0;
    bool verifier_enabled = true;
    if (!string_arg(args, "candidate_text", text, true, err, 0, 16384) ||
        !string_arg(args, "required_token", req_tok, false, err, 0, 256) ||
        !string_arg(args, "forbidden_token", forbid_tok, false, err, 0, 256) ||
        !integer_arg(args, "max_bytes", max_bytes, 0, 65536, err) ||
        !bool_arg(args, "verifier_enabled", verifier_enabled, err)) {
        return tool_fail(-32602, err);
    }
    cyber::energy::TextVerifierSpec spec;
    if (!req_tok.empty()) spec.required_tokens.push_back(req_tok);
    if (!forbid_tok.empty()) spec.forbidden_tokens.push_back(forbid_tok);
    spec.max_bytes = static_cast<size_t>(max_bytes);
    const auto checker = cyber::energy::make_text_checker(spec);
    cyber::energy::EnergyVerifierConfig cfg;
    cfg.k_candidates = 1;
    cfg.max_repair_rounds = 0;
    cfg.verifier_enabled = verifier_enabled;
    const auto proposer = [&](size_t idx, uint64_t, const std::vector<cyber::energy::EnergyTerm>&, int) {
        return cyber::energy::Candidate{"c" + std::to_string(idx), text};
    };
    const cyber::energy::EnergyReceipt r = cyber::energy::run_energy_verifier(cfg, proposer, checker);
    return read_ok("{\"verdict\":" + jstr(r.verdict) +
                   ",\"accepted\":" + (r.accepted_ok() ? "true" : "false") +
                   ",\"nodata\":" + jstr(r.nodata) +
                   ",\"rounds_used\":" + std::to_string(r.rounds_used) +
                   ",\"model_calls\":" + std::to_string(r.model_calls) +
                   ",\"receipt_sha256\":" + jstr(r.sha256) + "}");
}

ToolExecResult execute_clause_repair_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"draft", "forbidden_token", "replacement_token", "max_steps", "enabled"},
                        err)) {
        return tool_fail(-32602, err);
    }
    std::string draft;
    std::string forbid_tok;
    std::string repl_tok;
    long long max_steps = 4;
    bool enabled = true;
    if (!string_arg(args, "draft", draft, true, err, 0, 16384) ||
        !string_arg(args, "forbidden_token", forbid_tok, false, err, 0, 256) ||
        !string_arg(args, "replacement_token", repl_tok, false, err, 0, 256) ||
        !integer_arg(args, "max_steps", max_steps, 1, 16, err) ||
        !bool_arg(args, "enabled", enabled, err)) {
        return tool_fail(-32602, err);
    }
    cyber::clause_repair::ClauseRepairConfig cfg;
    cfg.enabled = enabled;
    cfg.max_steps = static_cast<uint32_t>(max_steps);
    const cyber::clause_repair::VerifierFn verifier = [&](std::string_view text) {
        cyber::clause_repair::VerifierReport rep;
        if (!forbid_tok.empty()) {
            const size_t pos = text.find(forbid_tok);
            if (pos != std::string_view::npos) {
                cyber::clause_repair::VerifierFailure f;
                f.clause_id = "CLAUSE:forbidden-token";
                f.reason = "contains " + forbid_tok;
                f.byte_start = pos;
                f.byte_end = pos + forbid_tok.size();
                f.confidence = 0.1;
                f.severity = 1.0;
                rep.failures.push_back(std::move(f));
            }
        }
        return rep;
    };
    const cyber::clause_repair::InfillFn infill = [&](const cyber::clause_repair::InfillRequest&) {
        return repl_tok;
    };
    const cyber::clause_repair::ClauseRepairResult r =
        cyber::clause_repair::run_clause_repair(draft, verifier, infill, cfg);
    return read_ok("{\"outcome\":" + jstr(cyber::clause_repair::clause_repair_outcome_name(r.outcome)) +
                   ",\"accepted\":" + (r.accepted ? "true" : "false") +
                   ",\"typed_reason\":" + jstr(r.typed_reason) +
                   ",\"receipts_count\":" + std::to_string(r.receipts.size()) +
                   ",\"remaining_failures\":" + std::to_string(r.remaining_failures.size()) +
                   ",\"text\":" + jstr(r.text) + "}");
}

ToolExecResult execute_sheaf_gate_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"repo"}, err)) return tool_fail(-32602, err);
    const std::string repo_dir = args.get("repo", ctx.repo_root.empty() ? "." : ctx.repo_root);
    std::error_code ec;
    const std::filesystem::path root = std::filesystem::path(repo_dir).lexically_normal();
    if (!std::filesystem::is_directory(root, ec)) {
        return read_nodata("repo-missing:" + repo_dir);
    }
    std::vector<std::filesystem::path> scan_roots;
    if (std::filesystem::is_directory(root / "include", ec)) scan_roots.push_back(root / "include");
    if (std::filesystem::is_directory(root / "src", ec)) scan_roots.push_back(root / "src");
    if (scan_roots.empty()) scan_roots.push_back(root);
    std::vector<std::string> rel_paths;
    for (const auto& sr : scan_roots) {
        std::error_code it_ec;
        for (std::filesystem::recursive_directory_iterator it(
                 sr, std::filesystem::directory_options::skip_permission_denied, it_ec),
             end;
             !it_ec && it != end && rel_paths.size() < 2000; it.increment(it_ec)) {
            if (!it->is_regular_file(it_ec)) continue;
            const std::string ext = it->path().extension().string();
            if (ext != ".h" && ext != ".hpp" && ext != ".cpp" && ext != ".cc") continue;
            const auto rel = std::filesystem::relative(it->path(), root, it_ec);
            if (!it_ec && !rel.empty()) rel_paths.push_back(rel.generic_string());
        }
    }
    std::sort(rel_paths.begin(), rel_paths.end());
    std::vector<std::pair<std::string, std::string>> file_texts;
    std::vector<cyber::kg::InterfaceSymbol> symbols;
    std::vector<std::pair<std::string, std::string>> includes;
    for (const std::string& rel : rel_paths) {
        std::ifstream in(root / rel);
        if (!in) continue;
        std::ostringstream ss;
        ss << in.rdbuf();
        std::string text = ss.str();
        for (auto& sym : cyber::kg::parse_interface_symbols(text, rel)) {
            symbols.push_back(std::move(sym));
        }
        file_texts.emplace_back(rel, std::move(text));
    }
    const auto aliases = cyber::kg::collect_workspace_aliases(file_texts);
    const auto build = cyber::kg::build_interface_sheaf(symbols, includes, aliases);
    cyber::kg::WorkspaceSheaf sheaf(
        build.stalk_dim > 0 ? build.stalk_dim : cyber::kg::kWorkspaceStalkDim);
    const auto gate = sheaf.gate(build.patch);
    const auto applied = sheaf.apply(build.patch);
    const auto report = sheaf.report();
    const auto duals = sheaf.dual_certificates();
    size_t duals_verified = 0;
    for (const auto& cert : duals) {
        if (cyber::kg::verify_dual_certificate(sheaf, cert)) ++duals_verified;
    }
    return read_ok("{\"verdict\":" + jstr(gate.accepted ? "OK:sheaf-gate" : "BLOCKED:sheaf-gate") +
                   ",\"allowed\":" + (gate.accepted ? "true" : "false") +
                   ",\"reason\":" + jstr(gate.reason) +
                   ",\"revision\":" + std::to_string(applied.revision) +
                   ",\"dim_h0\":" + std::to_string(report.dim_h0) +
                   ",\"dim_h1\":" + std::to_string(report.dim_h1) +
                   ",\"dual_certs\":" + std::to_string(duals.size()) +
                   ",\"dual_certs_verified\":" + std::to_string(duals_verified) +
                   ",\"receipt_sha256\":" + jstr(report.receipt_sha256) + "}");
}

ToolExecResult execute_temper_solve_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {"num_spins", "num_replicas", "sweeps", "seed"}, err)) {
        return tool_fail(-32602, err);
    }
    long long num_spins = 8;
    long long num_replicas = 4;
    long long sweeps = 32;
    long long seed = 42;
    if (!integer_arg(args, "num_spins", num_spins, 2, 32, err) ||
        !integer_arg(args, "num_replicas", num_replicas, 2, 16, err) ||
        !integer_arg(args, "sweeps", sweeps, 4, 512, err) ||
        !integer_arg(args, "seed", seed, 0, 1000000000LL, err)) {
        return tool_fail(-32602, err);
    }
    cyber::frontier::TemperModel model;
    cyber::frontier::temper_model_init(model, static_cast<uint32_t>(num_spins));
    for (uint32_t i = 0; i + 1 < static_cast<uint32_t>(num_spins); ++i) {
        const uint64_t mask[1] = {(1ULL << i) | (1ULL << (i + 1))};
        cyber::frontier::temper_add_clause(model, mask, 1, 0);
    }
    if (!cyber::frontier::temper_model_finalize(model)) {
        return read_nodata("temper-model-finalize-failed");
    }
    cyber::frontier::TemperParams params;
    params.num_replicas = static_cast<uint32_t>(num_replicas);
    params.t_min = 0.25;
    params.t_max = 8.0;
    params.sweeps = static_cast<uint32_t>(sweeps);
    params.seed = static_cast<uint64_t>(seed);
    const cyber::frontier::TemperResult res = cyber::frontier::temper_run(model, params);
    if (!res.ok) return read_nodata(res.detail);
    return read_ok("{\"verdict\":\"OK:temper-solve\",\"best_energy\":" +
                   std::to_string(res.best_energy) +
                   ",\"flip_accepts\":" + std::to_string(res.flip_accepts) +
                   ",\"flip_proposals\":" + std::to_string(res.flip_proposals) +
                   ",\"receipt_sha256\":" + jstr(res.receipt_sha256) + "}");
}

ToolExecResult execute_experiment_validate_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(
            args,
            {"experiment_id", "baseline_id", "decision_rule", "verdict", "evidence_ref",
             "tamper_rule"},
            err)) {
        return tool_fail(-32602, err);
    }
    std::string exp_id;
    std::string baseline_id;
    std::string rule;
    std::string verdict_s = "NODATA";
    std::string evidence_ref;
    bool tamper_rule = false;
    if (!string_arg(args, "experiment_id", exp_id, true, err, 1, 128) ||
        !string_arg(args, "baseline_id", baseline_id, true, err, 0, 128) ||
        !string_arg(args, "decision_rule", rule, true, err, 0, 512) ||
        !string_arg(args, "verdict", verdict_s, false, err, 1, 16) ||
        !string_arg(args, "evidence_ref", evidence_ref, false, err, 0, 256) ||
        !bool_arg(args, "tamper_rule", tamper_rule, err)) {
        return tool_fail(-32602, err);
    }
    cyber::experiment::ExperimentReceipt rec;
    rec.experiment_id = exp_id;
    rec.baseline_id = baseline_id;
    rec.decision_rule = rule;
    rec.hypothesis = "mcp-structural-check";
    rec.metric = "score";
    rec.direction = "maximize";
    rec.seeds = {1ULL, 2ULL};
    if (verdict_s == "HELD") rec.verdict = cyber::experiment::ExperimentVerdict::Held;
    else if (verdict_s == "KILLED") rec.verdict = cyber::experiment::ExperimentVerdict::Killed;
    else if (verdict_s == "REJECTED") rec.verdict = cyber::experiment::ExperimentVerdict::Rejected;
    else {
        rec.verdict = cyber::experiment::ExperimentVerdict::NoData;
        rec.verdict_reason = "NODATA:unmeasured";
    }
    if (!evidence_ref.empty()) rec.evidence_refs.push_back(evidence_ref);
    cyber::experiment::seal_experiment_receipt(rec);
    if (tamper_rule) rec.decision_rule += " [TAMPERED]";
    const auto v = cyber::experiment::validate_experiment_receipt(rec);
    return read_ok("{\"ok\":" + std::string(v.ok ? "true" : "false") +
                   ",\"reason\":" + jstr(v.reason) +
                   ",\"preregistration_sha256\":" + jstr(rec.preregistration_sha256) +
                   ",\"payload_sha256\":" + jstr(rec.payload_sha256) + "}");
}

ToolExecResult execute_route_explain_tool(const JsonArgs& args, McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(
            args, {"config", "task_class", "context_tokens", "privacy_strict", "require_zdr"},
            err)) {
        return tool_fail(-32602, err);
    }
    std::string config_path = args.get(
        "config", (std::filesystem::path(ctx.repo_root.empty() ? "." : ctx.repo_root) /
                   "config" / "providers.toml")
                      .string());
    std::string task_class = "chat";
    long long ctx_tokens = 1024;
    bool privacy_strict = false;
    bool require_zdr = false;
    if (!string_arg(args, "task_class", task_class, false, err, 0, 64) ||
        !integer_arg(args, "context_tokens", ctx_tokens, 0, 2000000, err) ||
        !bool_arg(args, "privacy_strict", privacy_strict, err) ||
        !bool_arg(args, "require_zdr", require_zdr, err)) {
        return tool_fail(-32602, err);
    }
    cyber::control::ModelRouter router;
    std::string rerr;
    if (!router.load(config_path, rerr)) return read_nodata(rerr);
    cyber::control::RouteRequest raw;
    raw.task_class = task_class;
    raw.context_tokens = static_cast<uint64_t>(ctx_tokens);
    raw.privacy_strict = privacy_strict;
    raw.require_zdr = require_zdr;
    cyber::control::RouteGuardrailReport gr;
    const cyber::control::RouteRequest req = cyber::control::sanitize_route_request(raw, &gr);
    std::vector<cyber::control::RouteExclusion> excluded;
    const auto ranked = router.rank(req, &excluded);
    std::ostringstream oss;
    oss << "{\"verdict\":\"OK:route-explain\",\"sanitized\":" << (gr.sanitized ? "true" : "false")
        << ",\"ranked\":[";
    for (size_t i = 0; i < ranked.size(); ++i) {
        if (i > 0) oss << ',';
        oss << "{\"provider\":" << jstr(ranked[i].provider)
            << ",\"model\":" << jstr(ranked[i].model)
            << ",\"score\":" << ranked[i].score
            << ",\"reason\":" << jstr(ranked[i].reason) << "}";
    }
    oss << "],\"excluded\":[";
    for (size_t i = 0; i < excluded.size(); ++i) {
        if (i > 0) oss << ',';
        oss << "{\"provider\":" << jstr(excluded[i].provider)
            << ",\"model\":" << jstr(excluded[i].model)
            << ",\"reason\":" << jstr(excluded[i].reason) << "}";
    }
    oss << "]}";
    return read_ok(oss.str());
}

ToolExecResult execute_mathlab_trial_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {"algo", "size", "seed"}, err)) return tool_fail(-32602, err);
    std::string algo;
    long long size = 8;
    long long seed = 42;
    if (!string_arg(args, "algo", algo, true, err, 2, 16) ||
        !integer_arg(args, "size", size, 2, 64, err) ||
        !integer_arg(args, "seed", seed, 0, 1000000000LL, err)) {
        return tool_fail(-32602, err);
    }
    if (algo == "DM-VNE") {
        cyber::frontier::DensityBeliefState st;
        st.rank = 2;
        st.dim = static_cast<uint32_t>(size);
        st.psi_re.assign(static_cast<size_t>(st.rank) * st.dim, 0.0);
        st.psi_im.assign(static_cast<size_t>(st.rank) * st.dim, 0.0);
        st.psi_re[0] = 1.0;
        st.psi_re[st.dim + 1] = 1.0;
        st.weights = {0.5, 0.5};
        const auto res = cyber::frontier::von_neumann_entropy(st);
        std::ostringstream oss;
        oss << "{\"algo\":\"DM-VNE\",\"ok\":" << (res.ok ? "true" : "false")
            << ",\"entropy\":" << res.entropy
            << ",\"used_avx2\":" << (res.used_avx2 ? "true" : "false")
            << ",\"reason\":" << jstr(res.reason) << "}";
        return read_ok(oss.str());
    }
    if (algo == "SB") {
        cyber::frontier::SbProblem prob;
        prob.n = static_cast<uint32_t>(size);
        prob.J.assign(static_cast<size_t>(prob.n) * prob.n, 0.0f);
        for (uint32_t i = 0; i + 1 < prob.n; ++i) {
            prob.J[static_cast<size_t>(i) * prob.n + (i + 1)] = 1.0f;
            prob.J[static_cast<size_t>(i + 1) * prob.n + i] = 1.0f;
        }
        cyber::frontier::SbConfig cfg;
        cfg.steps = 120;
        cfg.seed = static_cast<uint64_t>(seed);
        const auto res = cyber::frontier::sb_solve(prob, cfg);
        std::ostringstream oss;
        oss << "{\"algo\":\"SB\",\"ok\":" << (res.ok ? "true" : "false")
            << ",\"best_energy\":" << res.best_energy
            << ",\"used_avx2\":" << (res.used_avx2 ? "true" : "false")
            << ",\"reason\":" << jstr(res.reason) << "}";
        return read_ok(oss.str());
    }
    if (algo == "LORENTZ") {
        std::vector<std::pair<uint32_t, uint32_t>> edges;
        for (uint32_t i = 1; i < static_cast<uint32_t>(size); ++i) {
            edges.emplace_back((i - 1) / 2, i);
        }
        const auto emb = cyber::frontier::embed_tree_hsdte(static_cast<uint32_t>(size), edges);
        cyber::frontier::LorentzIndex idx;
        const bool ok = emb.ok && idx.build(emb.points, emb.kappa);
        const auto knn = ok ? idx.query_knn(idx.at(0), 3) : std::vector<cyber::frontier::LorentzNeighbor>{};
        std::ostringstream oss;
        oss << "{\"algo\":\"LORENTZ\",\"ok\":" << (ok ? "true" : "false")
            << ",\"nodes\":" << idx.size()
            << ",\"knn_count\":" << knn.size()
            << ",\"mean_edge_error\":" << emb.mean_edge_error << "}";
        return read_ok(oss.str());
    }
    if (algo == "PLANNER") {
        const bool ok = cyber::frontier::frontier_planner_canary();
        return read_ok("{\"algo\":\"PLANNER\",\"ok\":" + std::string(ok ? "true" : "false") + "}");
    }
    return tool_fail(-32602, "Invalid params: unknown algo " + algo);
}

ToolExecResult execute_validate_status_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {"alpha_num", "alpha_den", "u_class_open", "probes_per_class"}, err)) {
        return tool_fail(-32602, err);
    }
    long long alpha_num = 1;
    long long alpha_den = 10;
    long long probes_per_class = 10;
    bool u_class_open = false;
    if (!integer_arg(args, "alpha_num", alpha_num, 1, 50, err) ||
        !integer_arg(args, "alpha_den", alpha_den, 2, 100, err) ||
        !bool_arg(args, "u_class_open", u_class_open, err) ||
        !integer_arg(args, "probes_per_class", probes_per_class, 0, 1000, err)) {
        return tool_fail(-32602, err);
    }
    cyber::metrology::CoverageInputs in;
    in.prereg.category = "mcp-validate-status";
    in.prereg.epsilon_cat = 0.05;
    in.prereg.data_seen_at_declaration = 0;
    in.prereg.declared = true;
    in.u_class_failures_open = u_class_open;
    cyber::metrology::ClassProbeStats cls;
    cls.id = "C0";
    cls.probes = static_cast<size_t>(probes_per_class);
    cls.seeds = 3;
    cls.has_probe_design = true;
    cls.has_matched_null = true;
    cls.has_must_fail_control = true;
    cls.has_predicate_hash = true;
    in.classes.push_back(std::move(cls));
    const cyber::metrology::CoverageDecision dec = cyber::metrology::decide(in);

    cyber::metrology::SplitConformalV1 sc;
    std::vector<uint64_t> probs_q32;
    for (int i = 1; i <= 10; ++i) {
        probs_q32.push_back(cyber::metrology::SplitConformalV1::prob_to_q32(0.05 * i + 0.45));
    }
    sc.calibrate_from_probs_q32(probs_q32, static_cast<uint64_t>(alpha_num),
                                static_cast<uint64_t>(alpha_den));
    const uint64_t query_probs[2] = {
        cyber::metrology::SplitConformalV1::prob_to_q32(0.92),
        cyber::metrology::SplitConformalV1::prob_to_q32(0.08)};
    const auto cdec = sc.predict_q32(query_probs, 2);

    return read_ok("{\"coverage_verdict\":" + jstr(cyber::metrology::verdict_name(dec.verdict)) +
                   ",\"coverage_reason\":" + jstr(dec.reason) +
                   ",\"conformal_status\":" + std::to_string(static_cast<int>(cdec.status)) +
                   ",\"conformal_q_hat_q32\":" + std::to_string(cdec.threshold_q32) +
                   ",\"prediction_set_size\":" + std::to_string(cdec.prediction_set.size()) + "}");
}

ToolExecResult execute_runtime_tune_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"action", "model", "arch", "weights_gb", "max_ctx", "workload",
                         "kv_cache_type", "truncated", "oom", "rate_limited"},
                        err)) {
        return tool_fail(-32602, err);
    }
    std::string action = "probe";
    std::string model = "default-local";
    std::string arch;
    std::string workload = "chat_fast";
    std::string kv_cache_type = "q8_0";
    double weights_gb = 0.0;
    long long max_ctx = 32768;
    bool truncated = false;
    bool oom = false;
    bool rate_limited = false;

    if (!string_arg(args, "action", action, false, err, 1, 16) ||
        !string_arg(args, "model", model, false, err, 0, 256) ||
        !string_arg(args, "arch", arch, false, err, 0, 64) ||
        !number_arg(args, "weights_gb", weights_gb, 0.0, 1024.0, err) ||
        !integer_arg(args, "max_ctx", max_ctx, 256, 2097152, err) ||
        !string_arg(args, "workload", workload, false, err, 1, 32) ||
        !string_arg(args, "kv_cache_type", kv_cache_type, false, err, 1, 16) ||
        !bool_arg(args, "truncated", truncated, err) ||
        !bool_arg(args, "oom", oom, err) ||
        !bool_arg(args, "rate_limited", rate_limited, err)) {
        return tool_fail(-32602, err);
    }

    if (action != "probe" && action != "solve" && action != "adapt") {
        return tool_fail(-32602, "Invalid params: action must be probe, solve, or adapt");
    }

    const cyber::tune::RuntimeHardwareSnapshot hw = cyber::tune::probe_local_hardware();
    if (action == "probe") {
        return read_ok("{\"action\":\"probe\",\"vram_detected\":" +
                       std::string(hw.vram_detected ? "true" : "false") +
                       ",\"vram_total_bytes\":" + std::to_string(hw.vram_total_bytes) +
                       ",\"vram_free_bytes\":" + std::to_string(hw.vram_free_bytes) +
                       ",\"ram_total_bytes\":" + std::to_string(hw.ram_total_bytes) +
                       ",\"ram_available_bytes\":" + std::to_string(hw.ram_available_bytes) +
                       ",\"cpu_threads\":" + std::to_string(hw.cpu_threads) +
                       ",\"gpu_device_path\":" + jstr(hw.gpu_device_path) +
                       ",\"nodata\":" + jstr(hw.nodata) + "}");
    }

    cyber::tune::RuntimeWorkloadClass wcls = cyber::tune::RuntimeWorkloadClass::ChatFast;
    if (workload == "chat_fast") {
        wcls = cyber::tune::RuntimeWorkloadClass::ChatFast;
    } else if (workload == "long_context") {
        wcls = cyber::tune::RuntimeWorkloadClass::LongContext;
    } else if (workload == "batch_parallel") {
        wcls = cyber::tune::RuntimeWorkloadClass::BatchParallel;
    } else if (workload == "reasoning" || workload == "reasoning_deep") {
        wcls = cyber::tune::RuntimeWorkloadClass::ReasoningDeep;
    } else if (workload == "verify" || workload == "verification") {
        wcls = cyber::tune::RuntimeWorkloadClass::Verification;
    } else {
        return tool_fail(-32602, "Invalid params: unknown workload " + workload);
    }

    if (kv_cache_type != "q8_0" && kv_cache_type != "f16" && kv_cache_type != "q4_k_m") {
        return tool_fail(-32602, "Invalid params: unknown kv_cache_type " + kv_cache_type);
    }

    constexpr double kGiB = 1024.0 * 1024.0 * 1024.0;
    cyber::tune::RuntimeModelDescriptor desc;
    desc.model_id = model.empty() ? std::string("default-local") : model;
    desc.arch = arch;
    desc.weights_bytes = static_cast<uint64_t>(std::llround(weights_gb * kGiB));
    desc.max_context_length = static_cast<uint32_t>(max_ctx);

    const auto profile = cyber::tune::solve_runtime_load_profile(hw, desc, wcls, kv_cache_type);
    if (action == "solve") {
        return read_ok(cyber::tune::serialize_runtime_profile_json(profile));
    }

    cyber::tune::RuntimeTelemetryFeedback fb;
    fb.oom = oom;
    fb.rate_limited = rate_limited;
    fb.truncated = truncated;
    fb.ok = !oom && !rate_limited && !truncated;
    const auto adapted = cyber::tune::adapt_runtime_profile(profile, fb, hw);
    return read_ok(cyber::tune::serialize_runtime_profile_json(adapted));
}

ToolExecResult execute_reason_query_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"mode", "query", "input_text", "source_domain", "target_domain"},
                        err)) {
        return tool_fail(-32602, err);
    }
    std::string mode;
    std::string query;
    std::string input_text;
    std::string source_domain = "control";
    std::string target_domain = "storage";
    if (!string_arg(args, "mode", mode, true, err, 1, 32) ||
        !string_arg(args, "query", query, false, err, 0, 2048) ||
        !string_arg(args, "input_text", input_text, false, err, 0, 16384) ||
        !string_arg(args, "source_domain", source_domain, false, err, 0, 128) ||
        !string_arg(args, "target_domain", target_domain, false, err, 0, 128)) {
        return tool_fail(-32602, err);
    }

    if (mode == "deduce" || mode == "abduct") {
        cyber::reason::ReasoningGraph g;
        if (!input_text.empty()) g.ingest_nl_context(input_text, -1, "mcp_input");
        if (!query.empty()) g.ingest_nl_context(query, -1, "mcp_query");
        std::string target = query;
        if (g.node_count() == 0) {
            g.add_named_edge("config_drift", "abi_mismatch", "causes", 950000, "mcp_probe", 1);
            g.add_named_edge("abi_mismatch", "build_failure", "causes", 920000, "mcp_probe", 2);
            target = (mode == "deduce") ? "config_drift" : "build_failure";
        } else if (target.empty() || !g.has_node(target)) {
            target = (mode == "deduce") ? g.nodes().front().name : g.nodes().back().name;
        }
        const auto claim = (mode == "deduce") ? g.deduce(target) : g.abduct(target);
        const auto vr = g.verify_certificate(claim);
        return read_ok("{\"mode\":" + jstr(mode) +
                       ",\"vocab_count\":" + std::to_string(cyber::reason::relation_count()) +
                       ",\"status\":" + jstr(cyber::reason::reason_status_name(claim.status)) +
                       ",\"answer\":" + jstr(claim.answer) +
                       ",\"confidence_ppm\":" + std::to_string(claim.confidence_ppm) +
                       ",\"verify_valid\":" + (vr.valid ? "true" : "false") +
                       ",\"cert_sha256\":" + jstr(claim.cert_sha256) + "}");
    }

    if (mode == "discover" || mode == "disparate-bridge") {
        cyber::reason::DiscoveryRouter router;
        cyber::reason::DiscoveryInput din;
        din.query = query.empty() ? "cross-domain structural bridge" : query;
        din.source_domain = source_domain.empty() ? "control" : source_domain;
        din.target_domain = target_domain.empty() ? "storage" : target_domain;
        if (!input_text.empty()) {
            din.texts.push_back({"mcp-1", "mcp", din.source_domain, input_text});
        }
        din.edges.push_back({"pressure", "flow", "causes", "mcp", din.source_domain, 1.0, 1, false, false});
        din.edges.push_back({"voltage", "current", "causes", "mcp", din.target_domain, 1.0, 2, false, false});
        const auto mid = (mode == "disparate-bridge")
                             ? cyber::reason::ModeAdapterId::E18_Transfer
                             : router.select_mode(din.query);
        const auto bundle = router.route_and_execute(mid, din);
        return read_ok("{\"mode\":" + jstr(mode) +
                       ",\"adapter\":" + jstr(cyber::reason::DiscoveryRouter::mode_code(mid)) +
                       ",\"executed\":" + std::to_string(bundle.executed_count) +
                       ",\"ok_count\":" + std::to_string(bundle.ok_count) +
                       ",\"nodata_count\":" + std::to_string(bundle.nodata_count) +
                       ",\"aggregate_score\":" + std::to_string(bundle.aggregate_score) +
                       ",\"receipt_sha256\":" + jstr(bundle.combined_receipt_sha256) + "}");
    }

    if (mode == "syntergic") {
        cyber::synfield::FieldConfig fcfg;
        fcfg.n = 64;
        fcfg.deg = 4;
        fcfg.a = 0.15f;
        fcfg.iters = 8;
        std::vector<float> s0(fcfg.n, 0.25f);
        std::vector<float> u(fcfg.n, 0.05f);
        std::vector<float> out(fcfg.n, 0.0f);
        const auto mg = cyber::synfield::field_multigrid_settle(
            fcfg, s0.data(), u.data(), nullptr, nullptr, out.data(), 1e-4, 12, 2, 2, true, 300);
        const auto ha = cyber::ghrr::encode_symbol("A", 32);
        const auto hb = cyber::ghrr::encode_symbol("B", 32);
        const auto hab = cyber::ghrr::bind(ha, hb);
        const auto plaq = cyber::ghrr::compute_plaquette_holonomy(ha, hb, cyber::ghrr::dagger(hab), 1e-3);
        return read_ok("{\"mode\":\"syntergic\""
                       ",\"mg_rc\":" + std::to_string(mg.rc) +
                       ",\"mg_vcycles\":" + std::to_string(mg.vcycles) +
                       ",\"mg_work_speedup\":" + std::to_string(mg.work_speedup) +
                       ",\"plaquette_frobenius_error\":" + std::to_string(plaq.frobenius_error) +
                       ",\"plaquette_consistent\":" + (plaq.consistent ? "true" : "false") + "}");
    }

    return tool_fail(-32602, "Invalid params: unknown mode " + mode);
}

ToolExecResult execute_recursive_decompose_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {"mode", "query", "max_depth", "max_nodes"}, err)) {
        return tool_fail(-32602, err);
    }
    std::string mode = "sheaf-decompose";
    std::string query = "ABI consistency";
    long long max_depth = 3;
    long long max_nodes = 64;
    if (!string_arg(args, "mode", mode, false, err, 1, 32) ||
        !string_arg(args, "query", query, false, err, 0, 1024) ||
        !integer_arg(args, "max_depth", max_depth, 0, 6, err) ||
        !integer_arg(args, "max_nodes", max_nodes, 1, 256, err)) {
        return tool_fail(-32602, err);
    }

    cyber::recursive::RecursionBudget budget;
    budget.max_depth = static_cast<uint32_t>(max_depth);
    budget.max_nodes = static_cast<uint32_t>(max_nodes);

    if (mode == "latent-settle") {
        const cyber::recursive::LatentState init = {1.0, 0.5, -0.5, 0.25};
        const auto res = cyber::recursive::run_recursive_latent_settle(
            init, budget,
            [](const cyber::recursive::LatentState& prev, std::uint32_t) {
                cyber::recursive::LatentState next = prev;
                for (double& v : next) v *= 0.5;
                return next;
            });
        return read_ok("{\"mode\":\"latent-settle\""
                       ",\"ok\":" + std::string(res.ok ? "true" : "false") +
                       ",\"converged\":" + std::string(res.converged ? "true" : "false") +
                       ",\"flat_control\":" + std::string(res.telemetry.flat_control ? "true" : "false") +
                       ",\"rounds_run\":" + std::to_string(res.rounds_run) +
                       ",\"depth_reached\":" + std::to_string(res.telemetry.depth_reached) +
                       ",\"receipt_sha256\":" + jstr(res.telemetry.receipt_sha256) + "}");
    }

    if (mode == "sheaf-decompose") {
        const std::vector<cyber::recursive::RepoFileUnit> files = {
            {"mod_a.hpp", "struct Interface { int id; };\n", "mod_a", {}},
            {"mod_b.hpp", "struct Interface { double id; double extra; };\n", "mod_b", {}},
        };
        const auto res = cyber::recursive::run_fractal_sheaf_decompose(files, query, budget);
        return read_ok("{\"mode\":\"sheaf-decompose\""
                       ",\"total_h1_obstructions\":" + std::to_string(res.total_h1_obstructions) +
                       ",\"conflicts\":" + std::to_string(res.conflicts.size()) +
                       ",\"subtrees_expanded\":" + std::to_string(res.subtrees_expanded) +
                       ",\"subtrees_masked\":" + std::to_string(res.subtrees_masked) +
                       ",\"any_truncated\":" + std::string(res.any_truncated ? "true" : "false") +
                       ",\"depth_reached\":" + std::to_string(res.telemetry.depth_reached) +
                       ",\"receipt_sha256\":" + jstr(res.telemetry.receipt_sha256) + "}");
    }

    return tool_fail(-32602, "Invalid params: unknown mode " + mode);
}

ToolExecResult execute_workspace_secret_report_tool(const JsonArgs& args,
                                                    McpReadContext& ctx) {
    std::string err;
    if (!args_have_only(args, {"db"}, err)) return tool_fail(-32602, err);
    std::string db;
    if (!string_arg(args, "db", db, false, err, 1, 4096)) return tool_fail(-32602, err);
    if (!db.empty()) {
        std::filesystem::path path(db);
        if (path.is_relative()) path = std::filesystem::path(ctx.repo_root) / path;
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec) || ec) {
            return read_nodata("workspace-db-absent:" + bounded_str(db, 160));
        }
        try {
            cyber::workspace::WorkspaceIndexer idx(path.string());
            cyber::workspace::SecretScanSummary summary;
            if (!idx.secret_report(summary)) return read_nodata("secret-report-failed");
            if (!summary.scanned) return read_nodata("secret-scan-not-run");
            const std::string report = idx.secret_report_json();
            if (report.empty()) return read_nodata("secret-report-empty");
            return read_ok("{\"verdict\":\"OK:workspace-secret-report\",\"mode\":\"READ_ONLY\"" +
                           std::string(",\"source\":") + jstr(path.string()) +
                           ",\"scanned\":true,\"findings\":" +
                           std::to_string(summary.findings) +
                           ",\"files_with_findings\":" +
                           std::to_string(summary.files_with_findings) +
                           ",\"export_blocked\":" + jbool(summary.export_blocked) +
                           ",\"report\":" + report + "}");
        } catch (const std::exception& e) {
            return read_nodata("workspace-open-failed:" + bounded_str(e.what(), 120));
        }
    }
    const cyber::workspace::WorkspaceProbeResult probe =
        cyber::workspace::workspace_secret_scan_probe();
    if (!probe.proved) {
        std::string reason = probe.state.empty() ? std::string("probe-not-proved") : probe.state;
        if (reason.rfind("NODATA:", 0) == 0) reason = reason.substr(7);
        else if (reason.rfind("FAIL:", 0) == 0) reason = "fail:" + reason.substr(5);
        return read_nodata("workspace-secret-scan:" + reason);
    }
    return read_ok("{\"verdict\":\"OK:workspace-secret-scan\",\"mode\":\"PROBE\","
                   "\"state\":" + jstr(probe.state) +
                   ",\"receipt_sha256\":" + jstr(probe.receipt_sha256) +
                   ",\"detail\":" + jstr(probe.detail) + "}");
}

ToolExecResult execute_workspace_dispatch_receipt_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {}, err)) return tool_fail(-32602, err);
    const cyber::workspace::WorkspaceProbeResult probe =
        cyber::workspace::workspace_dispatch_probe();
    if (!probe.proved) {
        std::string reason = probe.state.empty() ? std::string("probe-not-proved") : probe.state;
        if (reason.rfind("NODATA:", 0) == 0) reason = reason.substr(7);
        else if (reason.rfind("FAIL:", 0) == 0) reason = "fail:" + reason.substr(5);
        return read_nodata("workspace-index-dispatch:" + reason);
    }
    const cyber::workspace::IndexerDispatchReceipt receipt =
        cyber::workspace::indexer_dispatch_receipt();
    std::string kernels;
    for (size_t i = 0; i < receipt.kernels.size(); ++i) {
        if (i > 0) kernels += ",";
        const cyber::workspace::IndexerKernelCounters& k = receipt.kernels[i];
        kernels += "{\"kernel\":" + jstr(k.kernel) +
                   ",\"advertised_avx2\":" + jbool(k.advertised_avx2) +
                   ",\"avx2_calls\":" + std::to_string(k.avx2_calls) +
                   ",\"scalar_calls\":" + std::to_string(k.scalar_calls) +
                   ",\"fallback_calls\":" + std::to_string(k.fallback_calls) +
                   ",\"state\":" + jstr(k.state) + "}";
    }
    return read_ok("{\"verdict\":\"OK:workspace-index-dispatch\",\"mode\":\"PROBE\","
                   "\"state\":" + jstr(probe.state) +
                   ",\"probe_receipt_sha256\":" + jstr(probe.receipt_sha256) +
                   ",\"receipt_sha256\":" + jstr(receipt.receipt_sha256) +
                   ",\"host_id\":" + jstr(receipt.host_id) +
                   ",\"avx2_attested\":" + jbool(receipt.avx2_attested) +
                   ",\"selected_rung\":" + jstr(receipt.selected_rung) +
                   ",\"detail\":" + jstr(probe.detail) +
                   ",\"kernels\":[" + kernels + "]}");
}

ToolExecResult execute_concept_miner_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"action", "source_nodes_json", "target_nodes_json", "candidate_json",
                         "lexical_min", "graph_jaccard_min", "min_signals"},
                        err)) {
        return tool_fail(-32602, err);
    }
    std::string action = "mine";
    if (!string_arg(args, "action", action, false, err, 1, 16)) {
        return tool_fail(-32602, err);
    }
    if (action != "mine" && action != "verify") {
        return tool_fail(-32602, "Invalid params: action must be mine or verify");
    }

    auto parse_node_corpus = [](const std::string& body, const char* label,
                                std::vector<cyber::kg::ConceptNode>& out,
                                std::string& reason) -> bool {
        const cyber::json::ParseResult parsed = cyber::json::parse(body, 32);
        if (!parsed.ok) {
            reason = std::string("malformed-") + label + "-json:" +
                     cyber::json::parse_error_name(parsed.error);
            return false;
        }
        if (parsed.value.kind != cyber::json::Value::Kind::Array) {
            reason = std::string(label) + "-not-array";
            return false;
        }
        if (parsed.value.items.empty()) {
            reason = std::string("empty-") + label;
            return false;
        }
        if (parsed.value.items.size() > 256) {
            reason = std::string(label) + "-too-large";
            return false;
        }
        for (const cyber::json::Value& item : parsed.value.items) {
            if (item.kind != cyber::json::Value::Kind::Object) {
                reason = std::string("invalid-") + label + "-node:not-object";
                return false;
            }
            for (const auto& field : item.fields) {
                static constexpr std::string_view kNodeFields[] = {
                    "id", "repo_uid", "name", "tokens", "neighbors",
                    "type_signature", "edge_label_signature", "arity", "evidence_refs",
                };
                bool known = false;
                for (const std::string_view name : kNodeFields) {
                    if (field.first == name) { known = true; break; }
                }
                if (!known) {
                    reason = std::string("invalid-") + label + "-node:unknown-field:" +
                             field.first;
                    return false;
                }
            }
            cyber::kg::ConceptNode node;
            if (!cyber::json::read_string(item, "id", &node.id) || node.id.empty() ||
                !cyber::json::read_string(item, "repo_uid", &node.repo_uid) ||
                node.repo_uid.empty() ||
                !cyber::json::read_string(item, "name", &node.name) || node.name.empty()) {
                reason = std::string("invalid-") + label +
                         "-node:id/repo_uid/name required strings";
                return false;
            }
            if (const cyber::json::Value* v = item.find("tokens")) {
                if (v->kind != cyber::json::Value::Kind::Array ||
                    !cyber::json::read_strings(item, "tokens", &node.tokens)) {
                    reason = std::string("invalid-") + label + "-node:tokens";
                    return false;
                }
            }
            if (const cyber::json::Value* v = item.find("neighbors")) {
                if (v->kind != cyber::json::Value::Kind::Array ||
                    !cyber::json::read_strings(item, "neighbors", &node.neighbors)) {
                    reason = std::string("invalid-") + label + "-node:neighbors";
                    return false;
                }
            }
            if (const cyber::json::Value* v = item.find("type_signature")) {
                if (v->kind != cyber::json::Value::Kind::String) {
                    reason = std::string("invalid-") + label + "-node:type_signature";
                    return false;
                }
                node.type_signature = v->text;
            }
            if (const cyber::json::Value* v = item.find("edge_label_signature")) {
                if (v->kind != cyber::json::Value::Kind::String) {
                    reason = std::string("invalid-") + label + "-node:edge_label_signature";
                    return false;
                }
                node.edge_label_signature = v->text;
            }
            if (const cyber::json::Value* v = item.find("arity")) {
                std::int64_t arity = 0;
                if (v->kind != cyber::json::Value::Kind::Number ||
                    !cyber::json::read_int64(item, "arity", &arity) || arity < 0 ||
                    arity > static_cast<std::int64_t>(UINT32_MAX)) {
                    reason = std::string("invalid-") + label + "-node:arity";
                    return false;
                }
                node.arity = static_cast<uint32_t>(arity);
            }
            if (const cyber::json::Value* refs = item.find("evidence_refs")) {
                if (refs->kind != cyber::json::Value::Kind::Array) {
                    reason = std::string("invalid-") + label + "-node:evidence_refs";
                    return false;
                }
                for (const cyber::json::Value& ref : refs->items) {
                    if (ref.kind != cyber::json::Value::Kind::Object) {
                        reason = std::string("invalid-") + label +
                                 "-node:evidence_ref-not-object";
                        return false;
                    }
                    for (const auto& field : ref.fields) {
                        if (field.first != "id" && field.first != "sha256") {
                            reason = std::string("invalid-") + label +
                                     "-node:evidence_ref-unknown-field:" + field.first;
                            return false;
                        }
                    }
                    cyber::kg::EvidenceRef ev;
                    if (!cyber::json::read_string(ref, "id", &ev.id) || ev.id.empty() ||
                        !cyber::json::read_string(ref, "sha256", &ev.sha256)) {
                        reason = std::string("invalid-") + label +
                                 "-node:evidence_ref requires id and sha256 strings";
                        return false;
                    }
                    node.evidence_refs.push_back(std::move(ev));
                }
            }
            out.push_back(std::move(node));
        }
        return true;
    };

    if (action == "verify") {
        std::string candidate_json;
        if (!string_arg(args, "candidate_json", candidate_json, false, err, 2, 65536)) {
            return tool_fail(-32602, err);
        }
        if (candidate_json.empty()) return read_nodata("missing-candidate");
        const cyber::json::ParseResult parsed = cyber::json::parse(candidate_json, 32);
        if (!parsed.ok) {
            return read_nodata(std::string("malformed-candidate-json:") +
                               cyber::json::parse_error_name(parsed.error));
        }
        if (parsed.value.kind != cyber::json::Value::Kind::Object) {
            return read_nodata("candidate-not-object");
        }
        for (const auto& field : parsed.value.fields) {
            static constexpr std::string_view kCandidateFields[] = {
                "source_id", "target_id", "source_repo", "target_repo", "score",
                "score_ppm", "corroborating_signals", "signals", "rationale",
                "state", "evidence_sha256",
            };
            bool known = false;
            for (const std::string_view name : kCandidateFields) {
                if (field.first == name) { known = true; break; }
            }
            if (!known) return read_nodata("invalid-candidate:unknown-field:" + field.first);
        }
        cyber::kg::ConceptCandidate c;
        if (!cyber::json::read_string(parsed.value, "source_id", &c.source_id) ||
            !cyber::json::read_string(parsed.value, "target_id", &c.target_id) ||
            !cyber::json::read_string(parsed.value, "source_repo", &c.source_repo) ||
            !cyber::json::read_string(parsed.value, "target_repo", &c.target_repo) ||
            !cyber::json::read_string(parsed.value, "rationale", &c.rationale) ||
            !cyber::json::read_string(parsed.value, "evidence_sha256", &c.evidence_sha256) ||
            !cyber::json::read_number(parsed.value, "score", &c.score)) {
            return read_nodata("invalid-candidate:bad-scalar-fields");
        }
        std::uint64_t score_ppm = 0;
        std::uint64_t corroborating = 0;
        std::string state;
        if (!cyber::json::read_uint64(parsed.value, "score_ppm", &score_ppm) ||
            score_ppm > 1000000u ||
            !cyber::json::read_uint64(parsed.value, "corroborating_signals", &corroborating) ||
            corroborating > 4u ||
            !cyber::json::read_string(parsed.value, "state", &state)) {
            return read_nodata("invalid-candidate:bad-count-or-state");
        }
        c.score_ppm = static_cast<uint32_t>(score_ppm);
        c.corroborating_signals = static_cast<uint32_t>(corroborating);
        if (state == "PROPOSED") {
            c.state = cyber::kg::PromotionState::Proposed;
        } else if (state == "PROMOTED") {
            c.state = cyber::kg::PromotionState::Promoted;
        } else {
            return read_nodata("invalid-candidate:state");
        }
        const cyber::json::Value* signals = parsed.value.find("signals");
        if (signals == nullptr || signals->kind != cyber::json::Value::Kind::Array) {
            return read_nodata("invalid-candidate:signals");
        }
        for (const cyber::json::Value& item : signals->items) {
            if (item.kind != cyber::json::Value::Kind::Object) {
                return read_nodata("invalid-candidate:signal-not-object");
            }
            for (const auto& field : item.fields) {
                if (field.first != "kind" && field.first != "fired" &&
                    field.first != "score" && field.first != "score_permille" &&
                    field.first != "detail") {
                    return read_nodata("invalid-candidate:unknown-signal-field:" +
                                       field.first);
                }
            }
            cyber::kg::SignalEvidence ev;
            std::string kind;
            std::string detail;
            std::uint64_t permille = 0;
            if (!cyber::json::read_string(item, "kind", &kind) ||
                !cyber::json::read_bool(item, "fired", &ev.fired) ||
                !cyber::json::read_number(item, "score", &ev.score) ||
                !cyber::json::read_uint64(item, "score_permille", &permille) ||
                !cyber::json::read_string(item, "detail", &detail) ||
                permille > 1000u) {
                return read_nodata("invalid-candidate:signal-fields");
            }
            if (kind == "lexical") ev.kind = cyber::kg::SignalKind::Lexical;
            else if (kind == "graph-neighborhood") ev.kind = cyber::kg::SignalKind::GraphNeighborhood;
            else if (kind == "type-arity") ev.kind = cyber::kg::SignalKind::TypeArity;
            else if (kind == "evidence") ev.kind = cyber::kg::SignalKind::Evidence;
            else return read_nodata("invalid-candidate:signal-kind");
            ev.score_permille = static_cast<uint32_t>(permille);
            ev.detail = std::move(detail);
            c.signals.push_back(std::move(ev));
        }
        const cyber::kg::CandidateVerification v = cyber::kg::verify_candidate(c);
        return read_ok("{\"verdict\":" + jstr(v.detail) +
                       ",\"status\":" + jstr(v.ok() ? "OK" : v.detail) +
                       ",\"ok\":" + jbool(v.ok()) +
                       ",\"promoted\":0" +
                       ",\"state\":" + jstr(cyber::kg::promotion_state_name(c.state)) +
                       ",\"corroborating_signals\":" + std::to_string(c.corroborating_signals) +
                       ",\"evidence_sha256\":" + jstr(c.evidence_sha256) + "}");
    }

    std::string source_json;
    std::string target_json;
    if (!string_arg(args, "source_nodes_json", source_json, false, err, 2, 65536) ||
        !string_arg(args, "target_nodes_json", target_json, false, err, 2, 65536)) {
        return tool_fail(-32602, err);
    }
    if (!args.has("source_nodes_json")) return read_nodata("missing-source-nodes");
    if (!args.has("target_nodes_json")) return read_nodata("missing-target-nodes");
    double lexical_min = 0.55;
    double graph_min = 0.50;
    long long min_signals = 2;
    if (!number_arg(args, "lexical_min", lexical_min, 0.0, 2.0, err) ||
        !number_arg(args, "graph_jaccard_min", graph_min, 0.0, 2.0, err) ||
        !integer_arg(args, "min_signals", min_signals, 0, 8, err)) {
        return tool_fail(-32602, err);
    }
    std::vector<cyber::kg::ConceptNode> source_nodes;
    std::vector<cyber::kg::ConceptNode> target_nodes;
    std::string reason;
    if (!parse_node_corpus(source_json, "source", source_nodes, reason)) {
        return read_nodata(reason);
    }
    if (!parse_node_corpus(target_json, "target", target_nodes, reason)) {
        return read_nodata(reason);
    }
    cyber::kg::MiningConfig cfg;
    cfg.lexical_min = lexical_min;
    cfg.graph_jaccard_min = graph_min;
    cfg.min_corroborating_signals = static_cast<uint32_t>(min_signals);
    const cyber::kg::ConceptMiningOutcome outcome =
        cyber::kg::mine_concept_proposals(source_nodes, target_nodes, cfg);
    if (outcome.status.rfind("NODATA:", 0) == 0) {
        return read_nodata(outcome.status.substr(7));
    }

    std::string candidates_json;
    for (size_t i = 0; i < outcome.result.candidates.size(); ++i) {
        const cyber::kg::ConceptCandidate& c = outcome.result.candidates[i];
        if (i > 0) candidates_json += ",";
        std::string sigs;
        for (size_t s = 0; s < c.signals.size(); ++s) {
            if (s > 0) sigs += ",";
            const cyber::kg::SignalEvidence& ev = c.signals[s];
            sigs += "{\"kind\":" + jstr(cyber::kg::signal_kind_name(ev.kind)) +
                    ",\"fired\":" + jbool(ev.fired) +
                    ",\"score\":" + std::to_string(ev.score) +
                    ",\"score_permille\":" + std::to_string(ev.score_permille) +
                    ",\"detail\":" + jstr(ev.detail) + "}";
        }
        candidates_json += "{\"source_id\":" + jstr(c.source_id) +
                           ",\"target_id\":" + jstr(c.target_id) +
                           ",\"source_repo\":" + jstr(c.source_repo) +
                           ",\"target_repo\":" + jstr(c.target_repo) +
                           ",\"score\":" + std::to_string(c.score) +
                           ",\"score_ppm\":" + std::to_string(c.score_ppm) +
                           ",\"corroborating_signals\":" +
                           std::to_string(c.corroborating_signals) +
                           ",\"signals\":[" + sigs + "]" +
                           ",\"rationale\":" + jstr(c.rationale) +
                           ",\"state\":" + jstr(cyber::kg::promotion_state_name(c.state)) +
                           ",\"evidence_sha256\":" + jstr(c.evidence_sha256) + "}";
    }
    return read_ok(
        "{\"verdict\":" + jstr(outcome.verdict) +
        ",\"status\":" + jstr(outcome.status) +
        ",\"mode\":\"READ_ONLY\"" +
        ",\"ok\":" + jbool(outcome.ok()) +
        ",\"proposed\":" + std::to_string(outcome.result.proposed) +
        ",\"promoted\":" + std::to_string(outcome.result.promoted) +
        ",\"pairs_evaluated\":" + std::to_string(outcome.result.pairs_evaluated) +
        ",\"same_repo_pairs_skipped\":" +
        std::to_string(outcome.result.same_repo_pairs_skipped) +
        ",\"suppressed_total\":" + std::to_string(outcome.result.suppressed_total) +
        ",\"rejected_tampered\":" + std::to_string(outcome.result.rejected_tampered) +
        ",\"verified_candidates\":" + std::to_string(outcome.verified_candidates) +
        ",\"rejected_candidates\":" + std::to_string(outcome.rejected_candidates) +
        ",\"digest\":" + jstr(outcome.result.digest) +
        ",\"audit_verdict\":" + jstr(outcome.audit.verdict) +
        ",\"audit_row\":" + jstr(outcome.audit.row) +
        ",\"candidates\":[" + candidates_json + "]}");
}

/* -------------------------------------------------------------------------
 * Plan 39 GitHarness Turn/Hypothesis DAG MCP surface.
 *
 * Shares the exact CLI backend (FrontierWalStore + GitHarnessDag): WAL-only
 * writes, parent-chain validation, abort isolation and Producer != Judge merge
 * gates are all enforced by the library, never duplicated here.
 * ------------------------------------------------------------------------- */
ToolExecResult typed_dag_error(std::string status) {
    if (status.rfind("NODATA:", 0) == 0 || status.rfind("RED:", 0) == 0 ||
        status.rfind("UNAUTHORIZED:", 0) == 0) {
        return tool_fail(-32001, std::move(status));
    }
    return read_nodata(status.empty() ? std::string("dag-operation-failed") : status);
}

ToolExecResult execute_dag_status_or_verify_tool(std::string_view action,
                                                 const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args, {"db"}, err)) return tool_fail(-32602, err);
    std::string db_path;
    if (!string_arg(args, "db", db_path, false, err, 0, 512)) {
        return tool_fail(-32602, err);
    }
    if (db_path.empty()) return read_nodata("frontier-db-not-provided");
    std::error_code ec;
    if (!std::filesystem::exists(db_path, ec) || ec) {
        return read_nodata("frontier-db-absent:" + db_path);
    }
    cyber::storage::FrontierWalStore wal;
    std::string werr;
    if (!wal.open(db_path, true, &werr)) {
        return typed_dag_error(werr.rfind("NODATA:", 0) == 0
                                   ? werr
                                   : "NODATA:wal-open-failed:" + bounded_str(werr, 120));
    }
    cyber::dag::GitHarnessDag dag;
    std::string lerr;
    if (!dag.load(wal, &lerr)) {
        return typed_dag_error(lerr.empty() ? std::string("RED:dag-load-failed") : lerr);
    }
    std::string cerr;
    std::string perr;
    const bool chain_ok = dag.verify_chain(&cerr);
    const bool parents_ok = wal.verify_git_harness_parents(&perr);
    const bool ok = chain_ok && parents_ok && cerr.empty() && perr.empty();
    const std::string verdict =
        ok ? std::string("OK:dag-") + std::string(action)
           : (!cerr.empty() ? cerr : (!perr.empty() ? perr : "RED:dag-invalid"));
    if (!ok) return typed_dag_error(verdict);

    size_t root_count = 0;
    size_t talker = 0;
    size_t reasoner = 0;
    const auto nodes = dag.nodes();
    for (const auto& n : nodes) {
        if (n.kind == cyber::dag::GitHarnessNodeKind::Root) ++root_count;
        if (n.mode == cyber::dag::GitHarnessMode::Talker) ++talker;
        else if (n.mode == cyber::dag::GitHarnessMode::Reasoner) ++reasoner;
    }
    const auto tips = dag.tips();
    std::ostringstream os;
    os << "{\"verb\":\"loop\",\"sub\":\"dag\",\"action\":" << jstr(action)
       << ",\"ok\":true,\"verdict\":" << jstr(verdict)
       << ",\"node_count\":" << nodes.size()
       << ",\"root_count\":" << root_count
       << ",\"talker_count\":" << talker
       << ",\"reasoner_count\":" << reasoner
       << ",\"chain_ok\":" << jbool(chain_ok)
       << ",\"wal_parents_ok\":" << jbool(parents_ok)
       << ",\"error\":\"\",\"tips\":[";
    for (size_t i = 0; i < tips.size(); ++i) {
        if (i) os << ",";
        os << jstr(tips[i]);
    }
    os << "],\"nodes\":[";
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (i) os << ",";
        const auto& n = nodes[i];
        os << "{\"node_sha256\":" << jstr(n.node_sha256)
           << ",\"kind\":" << jstr(cyber::dag::git_harness_kind_name(n.kind))
           << ",\"mode\":" << jstr(cyber::dag::git_harness_mode_name(n.mode))
           << ",\"phase\":" << jstr(n.phase)
           << ",\"provenance\":"
           << jstr(cyber::dag::git_harness_provenance_name(n.provenance_channel))
           << ",\"hypothesis_id\":" << jstr(n.hypothesis_id)
           << ",\"receipt_sha256\":" << jstr(n.receipt_sha256)
           << ",\"parents\":[";
        for (size_t j = 0; j < n.parent_sha256.size(); ++j) {
            if (j) os << ",";
            os << jstr(n.parent_sha256[j]);
        }
        os << "]}";
    }
    os << "]}";
    return read_ok(os.str());
}

ToolExecResult execute_dag_append_tool(const JsonArgs& args) {
    std::string err;
    if (!args_have_only(args,
                        {"db", "kind", "mode", "phase", "provenance", "parents",
                         "payload", "content", "reason", "receipt_sha",
                         "receipt_sha256", "verdict", "producer_plane",
                         "judge_plane", "belief_diff_sha", "belief_diff_sha256",
                         "hypothesis_id"},
                        err)) {
        return tool_fail(-32602, err);
    }
    std::string db_path;
    std::string kind_s = "turn";
    std::string mode_s = "talker";
    std::string phase = "PH0";
    std::string provenance_s = "system";
    std::string parents_s;
    std::string payload = "{}";
    std::string content;
    std::string reason;
    std::string receipt_sha;
    std::string receipt_sha256;
    std::string verdict;
    std::string producer_plane;
    std::string judge_plane;
    std::string belief_diff_sha;
    std::string belief_diff_sha256;
    std::string hypothesis_id;
    if (!string_arg(args, "db", db_path, false, err, 0, 512) ||
        !string_arg(args, "kind", kind_s, false, err, 1, 16) ||
        !string_arg(args, "mode", mode_s, false, err, 1, 16) ||
        !string_arg(args, "phase", phase, false, err, 1, 32) ||
        !string_arg(args, "provenance", provenance_s, false, err, 1, 32) ||
        !string_arg(args, "parents", parents_s, false, err, 0, 8192) ||
        !string_arg(args, "payload", payload, false, err, 0, 16384) ||
        !string_arg(args, "content", content, false, err, 0, 16384) ||
        !string_arg(args, "reason", reason, false, err, 0, 4096) ||
        !string_arg(args, "receipt_sha", receipt_sha, false, err, 0, 128) ||
        !string_arg(args, "receipt_sha256", receipt_sha256, false, err, 0, 128) ||
        !string_arg(args, "verdict", verdict, false, err, 0, 32) ||
        !string_arg(args, "producer_plane", producer_plane, false, err, 0, 128) ||
        !string_arg(args, "judge_plane", judge_plane, false, err, 0, 128) ||
        !string_arg(args, "belief_diff_sha", belief_diff_sha, false, err, 0, 128) ||
        !string_arg(args, "belief_diff_sha256", belief_diff_sha256, false, err, 0, 128) ||
        !string_arg(args, "hypothesis_id", hypothesis_id, false, err, 0, 128)) {
        return tool_fail(-32602, err);
    }
    if (db_path.empty()) return read_nodata("frontier-db-not-provided");
    if (receipt_sha.empty()) receipt_sha = receipt_sha256;
    if (belief_diff_sha.empty()) belief_diff_sha = belief_diff_sha256;

    cyber::dag::GitHarnessMode mode;
    if (!cyber::dag::git_harness_parse_mode(mode_s, mode)) {
        return typed_dag_error("NODATA:unknown-mode:" + mode_s);
    }
    cyber::dag::GitHarnessNodeKind kind;
    if (!cyber::dag::git_harness_parse_kind(kind_s, kind)) {
        return typed_dag_error("NODATA:unknown-kind:" + kind_s);
    }
    cyber::dag::GitHarnessProvenance prov;
    if (!cyber::dag::git_harness_parse_provenance(provenance_s, prov)) {
        return typed_dag_error("NODATA:unknown-provenance:" + provenance_s);
    }

    cyber::storage::FrontierWalStore wal;
    std::string werr;
    if (!wal.open(db_path, false, &werr)) {
        return typed_dag_error(werr.rfind("NODATA:", 0) == 0
                                   ? werr
                                   : "NODATA:wal-open-failed:" + bounded_str(werr, 120));
    }
    cyber::dag::GitHarnessDag dag;
    std::string lerr;
    if (!dag.load(wal, &lerr)) {
        return typed_dag_error(lerr.empty() ? std::string("RED:dag-load-failed") : lerr);
    }

    cyber::dag::GitHarnessAppendSpec spec;
    spec.kind = kind;
    spec.mode = mode;
    spec.phase = phase;
    spec.provenance_channel = prov;
    spec.hypothesis_id = hypothesis_id;
    spec.belief_diff_sha256 = belief_diff_sha;
    spec.receipt_sha256 = receipt_sha;
    spec.ts_ns = static_cast<int64_t>(cyber::core::now_ns());
    {
        size_t start = 0;
        while (start <= parents_s.size()) {
            const size_t comma = parents_s.find(',', start);
            const size_t end =
                (comma == std::string::npos) ? parents_s.size() : comma;
            if (end > start) spec.parents.emplace_back(parents_s.substr(start, end - start));
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
    }
    if (kind == cyber::dag::GitHarnessNodeKind::Turn && args.has("content")) {
        spec.payload_json = "{\"content\":" + jstr(content) + "}";
    } else if (kind == cyber::dag::GitHarnessNodeKind::Abort && args.has("reason")) {
        spec.payload_json = "{\"reason\":" + jstr(reason) + "}";
    } else if (args.has("payload")) {
        spec.payload_json = payload;
    } else {
        spec.payload_json = "{}";
    }
    if (kind == cyber::dag::GitHarnessNodeKind::Merge) {
        spec.merge_receipt.receipt_sha256 = receipt_sha;
        spec.merge_receipt.producer_plane = producer_plane;
        spec.merge_receipt.judge_plane = judge_plane;
        spec.merge_receipt.verdict = verdict;
    }
    const auto res = dag.append(spec);
    if (!res.ok) return typed_dag_error(res.status);
    std::string perr;
    if (!dag.persist(wal, &perr)) {
        return typed_dag_error(perr.empty() ? std::string("NODATA:wal-persist-failed")
                                            : perr);
    }
    if (!wal.verify_git_harness_parents(&perr)) {
        return typed_dag_error(perr.empty() ? std::string("RED:wal-parents-invalid")
                                            : perr);
    }
    std::ostringstream os;
    os << "{\"verb\":\"loop\",\"sub\":\"dag\",\"action\":\"append\""
       << ",\"ok\":true,\"verdict\":\"OK:dag-append\""
       << ",\"node_sha256\":" << jstr(res.node_sha256)
       << ",\"kind\":" << jstr(cyber::dag::git_harness_kind_name(kind))
       << ",\"mode\":" << jstr(cyber::dag::git_harness_mode_name(mode))
       << ",\"phase\":" << jstr(phase)
       << ",\"parents\":[";
    for (size_t i = 0; i < spec.parents.size(); ++i) {
        if (i) os << ",";
        os << jstr(spec.parents[i]);
    }
    os << "],\"receipt_sha256\":" << jstr(receipt_sha)
       << ",\"hypothesis_id\":" << jstr(hypothesis_id)
       << ",\"wal_status\":\"persisted\"}";
    return read_ok(os.str());
}

ToolExecResult execute_plan31_tool(std::string_view tool, const JsonArgs& args,
                                   McpReadContext& ctx) {
    if (tool == "harness_fleet_list") return execute_fleet_list_tool(args, ctx);
    if (tool == "harness_iso_profile") return execute_iso_profile_tool(args, ctx);
    if (tool == "harness_frontier_arena") return execute_frontier_arena_tool(args);
    if (tool == "harness_uscwm_query") return execute_uscwm_query_tool(args, ctx);
    if (tool == "harness_ast_crdt_check") return execute_ast_crdt_check_tool(args);
    if (tool == "harness_shadow_canary") return execute_shadow_canary_tool(args);
    if (tool == "harness_immune_audit") return execute_immune_audit_tool(args, ctx);
    if (tool == "harness_attest_verify") return execute_attest_verify_tool(args, ctx);
    if (tool == "harness_plan_audit") return execute_plan_audit_tool(args, ctx);
    if (tool == "harness_sheaf_report") return execute_sheaf_report_tool(args, ctx);
    if (tool == "harness_governor_status") return execute_governor_status_tool(args);
    if (tool == "harness_provider_matrix") return execute_provider_matrix_tool(args, ctx);
    if (tool == "harness_mathlab_canary") return execute_mathlab_canary_tool(args);
    if (tool == "harness_bridge_status") return execute_bridge_status_tool(args);
    if (tool == "harness_bridge_calibrate") return execute_bridge_calibrate_tool(args);
    if (tool == "harness_bridge_certify") return execute_bridge_certify_tool(args);
    if (tool == "harness_bridge_verify_writeback") return execute_bridge_verify_writeback_tool(args);
    if (tool == "harness_bridge_verify") return execute_bridge_verify_tool(args);
    if (tool == "harness_bridge_infer") return execute_bridge_infer_tool(args);
    if (tool == "harness_workflow_run") return execute_workflow_run_tool(args);
    if (tool == "harness_forage_preview") return execute_forage_preview_tool(args);
    if (tool == "harness_belief_query") return execute_belief_query_tool(args, ctx);
    if (tool == "harness_observation_fetch") return execute_observation_fetch_tool(args, ctx);
    if (tool == "harness_energy_verify") return execute_energy_verify_tool(args);
    if (tool == "harness_clause_repair") return execute_clause_repair_tool(args);
    if (tool == "harness_sheaf_gate") return execute_sheaf_gate_tool(args, ctx);
    if (tool == "harness_temper_solve") return execute_temper_solve_tool(args);
    if (tool == "harness_experiment_validate") return execute_experiment_validate_tool(args);
    if (tool == "harness_route_explain") return execute_route_explain_tool(args, ctx);
    if (tool == "harness_mathlab_trial") return execute_mathlab_trial_tool(args);
    if (tool == "harness_validate_status") return execute_validate_status_tool(args);
    if (tool == "harness_runtime_tune") return execute_runtime_tune_tool(args);
    if (tool == "harness_reason_query") return execute_reason_query_tool(args);
    if (tool == "harness_recursive_decompose") return execute_recursive_decompose_tool(args);
    if (tool == "harness_concept_miner") return execute_concept_miner_tool(args);
    if (tool == "harness_dag_status") {
        return execute_dag_status_or_verify_tool("status", args);
    }
    if (tool == "harness_dag_verify") {
        return execute_dag_status_or_verify_tool("verify", args);
    }
    if (tool == "harness_dag_append") return execute_dag_append_tool(args);
    return tool_fail(-32601, "Tool not found: " + std::string(tool));
}

ToolExecResult execute_chat_tool(const std::string& arguments_json,
                                 McpReadContext& ctx, ClientScope& client) {
    JsonArgs args;
    if (!arguments_json.empty() && !parse_args_object(arguments_json, args)) {
        return tool_fail(-32602, "Invalid params: malformed arguments object");
    }
    const std::string message =
        args.get("message", args.get("input", args.get("prompt", args.get("text"))));
    const bool blank = std::all_of(message.begin(), message.end(), [](unsigned char c) {
        return std::isspace(c) != 0;
    });
    if (message.empty() || blank) {
        return tool_fail(-32602, "Invalid params: message is required");
    }

    if (client.store == nullptr) {
        try {
            client.store = std::make_unique<cyber::control::ConversationStore>(
                client.conversation_db);
        } catch (const std::exception& e) {
            return read_nodata("conversation-store-unavailable:" +
                               bounded_str(e.what(), 120));
        }
    }
    /* Plan 39 production wiring: chat turns are mirrored into the shared
     * frontier WAL GitHarnessDag derived from the daemon/control DB path.
     * Enable-safe: an unavailable frontier WAL never blocks conversation
     * storage, and the typed mirror status is reported on every response. */
    if (!ctx.frontier_db_path.empty() && !client.store->dag_mirror_enabled()) {
        std::string mirror_err;
        if (!client.store->enable_dag_mirror(ctx.frontier_db_path, &mirror_err)) {
            std::fprintf(stderr, "cyber-mcp: %s\n",
                         mirror_err.empty()
                             ? "NODATA:dag-mirror-enable-failed"
                             : mirror_err.c_str());
        }
    }

    /* Optional explicit continuation: an existing conversation_id resumes that
     * exact turn DAG; session_id/session_key selects the persistent chat
     * session mapping. An unknown conversation_id is typed absence, never a
     * silently fabricated new conversation. */
    const std::string requested_conversation =
        args.get("conversation_id", args.get("conversation"));
    const std::string session_key =
        args.get("session_id", args.get("session_key", client.id));
    std::string conversation_id;
    bool reused = false;
    if (!requested_conversation.empty()) {
        if (!client.store->has_conversation(requested_conversation)) {
            return read_nodata("conversation-id-unknown:" +
                               bounded_str(requested_conversation, 80));
        }
        conversation_id = requested_conversation;
        reused = true;
    } else {
        try {
            conversation_id = cyber::control::resume_conversation(
                *client.store, client.chat_sessions_db, session_key, "mcp-chat", &reused);
        } catch (const std::exception& e) {
            return read_nodata("conversation-resume-failed:" + bounded_str(e.what(), 120));
        }
    }

    std::string parent_turn_id;
    try {
        const auto history = client.store->history(conversation_id);
        if (!history.empty()) parent_turn_id = history.back().id;
    } catch (const std::exception&) {
        return read_nodata("conversation-history-failed");
    }

    const cyber::control::Intent intent = cyber::control::classify(message);
    const std::string intent_token = cyber::control::intent_name(intent);
    std::string reply;
    std::string reply_class = "NODATA";
    try {
        const cyber::control::Turn op = client.store->append_turn(
            conversation_id, parent_turn_id, cyber::control::Role::Operator, message,
            intent_token, {}, cyber::control::RenderClass::NoData);

        /* UniversalMemory / project-memory recall for grounded free text,
         * read from a private snapshot so the live store's -wal/-shm is never
         * touched. An absent store clears the source (typed absence at the
         * citation layer), never an invented unit. */
        std::shared_ptr<ReadOnlyLedger> memory_snapshot;
        if (ctx.client != nullptr && !ctx.client->memory_store.empty()) {
            std::error_code ec;
            if (std::filesystem::exists(ctx.client->memory_store, ec) && !ec) {
                memory_snapshot =
                    std::make_shared<ReadOnlyLedger>(ctx.client->memory_store);
            }
        }
        if (memory_snapshot) {
            cyber::control::bind_unknown_turn_memory_lookup(
                [memory_snapshot](std::string_view query) {
                    try {
                        return recall_memory_units_ro(memory_snapshot->snapshot(), query);
                    } catch (const std::exception&) {
                        return std::vector<std::string>{};
                    }
                });
        } else {
            cyber::control::bind_unknown_turn_memory_lookup({});
        }

        if (intent == cyber::control::Intent::Unknown) {
            reply = cyber::control::ground_unknown_turn_into(
                *client.store, conversation_id, op.id, message);
            reply_class = reply.rfind("NODATA:", 0) == 0 ? "NODATA" : "FACT";
        } else {
            const std::string ledger_path =
                ctx.wal != nullptr ? ctx.wal->snapshot() : std::string();
            cyber::control::IntentContext ictx;
            /* Read-only observation sources: the paths are resolved here, the
             * queries live in conversation.cpp. An absent ledger/path stays a
             * typed NODATA (control-db-absent, goals-table-absent, ...), never
             * a zero that reads as health. */
            ictx.control_db_path = ledger_path;
            ictx.goals_db_path   = (std::filesystem::path(ctx.repo_root) / ".cyber" /
                                 "goals.db").string();
            ictx.sealed_json = []() { return std::string("NODATA:sealed-source-absent"); };
            ictx.help_text = []() {
                return std::string(
                    "status | task <id> | failures | sealed | pause | resume | approve <arg>"
                    " | steer <arg> | dispatch <arg> | help");
            };
            ictx.store           = client.store.get();
            ictx.conversation_id = conversation_id;
            ictx.parent_turn_id  = op.id;

            std::string arg;
            const size_t sp = message.find(' ');
            if (sp != std::string::npos) arg = message.substr(sp + 1);
            reply = cyber::control::execute(intent, ictx, arg);

            const bool proposal = intent == cyber::control::Intent::Pause ||
                                  intent == cyber::control::Intent::Resume ||
                                  intent == cyber::control::Intent::Approve ||
                                  intent == cyber::control::Intent::Steer ||
                                  intent == cyber::control::Intent::Dispatch;
            const bool nodata = reply.rfind("NODATA:", 0) == 0;
            reply_class = nodata ? "NODATA" : (proposal ? "HYPOTHESIS" : "FACT");
            if (!proposal) {
                client.store->append_turn(
                    conversation_id, op.id, cyber::control::Role::Controller, reply,
                    intent_token, {},
                    nodata ? cyber::control::RenderClass::NoData
                           : cyber::control::RenderClass::Fact);
            }
        }
        cyber::control::bind_unknown_turn_memory_lookup({});
    } catch (const std::exception& e) {
        cyber::control::bind_unknown_turn_memory_lookup({});
        return read_nodata("chat-turn-failed:" + bounded_str(e.what(), 120));
    }

    std::string verdict = "OK:chat";
    if (reply.rfind("NODATA:", 0) == 0) {
        const size_t sp = reply.find(' ');
        verdict = sp == std::string::npos ? reply : reply.substr(0, sp);
    }
    return read_ok("{\"verdict\":" + jstr(verdict) +
                   ",\"client_id\":" + jstr(client.id) +
                   ",\"conversation_id\":" + jstr(conversation_id) +
                   ",\"session_key\":" + jstr(session_key) +
                   ",\"reused\":" + jbool(reused) +
                   ",\"intent\":" + jstr(intent_token) +
                   ",\"message\":" + jstr(message) +
                   ",\"reply_class\":" + jstr(reply_class) +
                   ",\"reply\":" + jstr(reply) +
                   ",\"dag_mirror_status\":" +
                   jstr(client.store->dag_mirror_last_status()) +
                   ",\"dag_node_sha256\":" +
                   jstr(client.store->dag_mirror_last_node_sha256()) + "}");
}

std::optional<cyber::control::Phase> parse_phase_token(const std::string& token) {
    if (token.empty()) return cyber::control::Phase::P0_RECON;
    for (uint8_t i = 0; i < 7; ++i) {
        const auto phase = static_cast<cyber::control::Phase>(i);
        const std::string name(cyber::control::phase_name(phase));
        if (token == name) return phase;
        if (token.size() <= 2 && name.rfind(token, 0) == 0) return phase;
    }
    return std::nullopt;
}

const char* memory_field_name(cyber::resources::HwField field) {
    using H = cyber::resources::HwField;
    switch (field) {
        case H::Rss:           return "rss";
        case H::VmSize:        return "vm_size";
        case H::Available:     return "available";
        case H::CgroupCurrent: return "cgroup_current";
        case H::CgroupMax:     return "cgroup_max";
        case H::PsiSome:       return "psi_some";
        case H::Count:         return "count";
    }
    return "unknown";
}

ToolExecResult execute_read_tool(std::string_view tool, const std::string& arguments_json,
                                 McpReadContext& ctx) {
    JsonArgs args;
    if (!arguments_json.empty() && !parse_args_object(arguments_json, args)) {
        return tool_fail(-32602, "Invalid params: malformed arguments object");
    }

    /* Signed-only mutating tools: fail closed before any backend is consulted. */
    if (is_signed_only_tool(tool)) {
        const std::string signer    = args.get("signer");
        const std::string signature = args.get("signature");
        if (signer.empty() || !is_hex64(signature)) {
            return tool_fail(-32002, "UNAUTHORIZED:missing-or-invalid-signed-command");
        }
        if (tool == "harness_dispatch_to_local_harness") {
            return read_nodata("no-local-harness-transport");
        }
        return read_nodata("no-evolution-engine-bound");
    }

    /* ------------------------------------------------ federation surface --- */
    if (tool.rfind("harness_inbox_", 0) == 0) return execute_inbox_tool(tool, args, ctx);
    if (tool == "harness_rdf_query")     return execute_rdf_query(args, ctx);
    if (tool == "harness_upgrade_status") return execute_upgrade_status(args, ctx);
    if (tool == "harness_project_list")  return execute_project_list(args, ctx);

    /* --------------------------------------- Plan 31 v3 introspection --- */
    if (tool == "harness_workspace_secret_report") {
        return execute_workspace_secret_report_tool(args, ctx);
    }
    if (tool == "harness_workspace_dispatch_receipt") {
        return execute_workspace_dispatch_receipt_tool(args);
    }
    if (is_plan31_tool(tool)) return execute_plan31_tool(tool, args, ctx);

    /* Per-client state introspection: the caller's own namespace, protocol
     * negotiation record and counters. Another client's id can be named
     * explicitly, which is exactly what makes cross-client isolation
     * observable (and what the shared-state negative control violates). */
    if (tool == "harness_client_state") {
        if (ctx.client == nullptr) return read_nodata("client-scope-absent");
        const ClientScope& c = *ctx.client;
        return read_ok("{\"verdict\":\"OK:client-state\",\"client_id\":" + jstr(c.id) +
                       ",\"session_id\":" + jstr(c.session_id) +
                       ",\"state_root\":" + jstr(c.state_root) +
                       ",\"conversation_db\":" + jstr(c.conversation_db) +
                       ",\"chat_sessions_db\":" + jstr(c.chat_sessions_db) +
                       ",\"memory_store\":" + jstr(c.memory_store) +
                       ",\"requested_protocol\":" + jstr(c.requested_protocol) +
                       ",\"negotiated_protocol\":" + jstr(c.negotiated_protocol) +
                       ",\"protocol_status\":" + jstr(c.protocol_status) +
                       ",\"federation_role\":" + jstr(c.federation_role) +
                       ",\"federation_authority\":" + jstr(c.federation_authority) +
                       ",\"lease_epoch\":" + std::to_string(c.lease_epoch) +
                       ",\"lease_id\":" + jstr(c.lease_id) +
                       ",\"initialize_count\":" + std::to_string(c.initialize_count) +
                       ",\"tool_calls\":" + std::to_string(c.tool_calls) + "}");
    }

    /* ------------------------------------------------------ telemetry --- */
    if (tool == "harness_v3_telemetry") {
        const auto dc = cyber::cognitive::dispatch_counters();
        std::ostringstream abi;
        abi << "0x" << std::hex << cyber_abi_version();
        std::string out = "{\"verdict\":\"OK:process-telemetry\",\"abi\":" + jstr(abi.str()) +
                          ",\"rss_mib\":" + std::to_string(cyber::core::get_process_rss_mib()) +
                          ",\"dispatch\":{\"scalar_calls\":" + std::to_string(dc.scalar_calls) +
                          ",\"avx2_calls\":" + std::to_string(dc.avx2_calls) +
                          ",\"avx2_fallback_calls\":" + std::to_string(dc.avx2_fallback_calls) +
                          ",\"sse42_calls\":" + std::to_string(dc.sse42_calls) +
                          ",\"avx2_fma_calls\":" + std::to_string(dc.avx2_fma_calls) +
                          ",\"avx512_calls\":" + std::to_string(dc.avx512_calls) +
                          ",\"rung_selected\":" + std::to_string(dc.rung_selected) +
                          ",\"hardware_rung_selected\":" + std::to_string(dc.hardware_rung_selected) +
                          "}";
        if (ctx.lattice != nullptr) {
            out += ",\"kg_epoch\":" + std::to_string(ctx.lattice->graph_epoch()) +
                   ",\"live_nodes\":" + std::to_string(ctx.lattice->live_node_count()) +
                   ",\"stale_nodes\":" + std::to_string(ctx.lattice->stale_node_count()) +
                   ",\"tesseract_gen\":" +
                   std::to_string(ctx.lattice->tesseract_root().current_generation_id());
            if (ctx.lattice_index != nullptr) {
                std::lock_guard<std::mutex> lk(ctx.lattice_index->mu);
                out += ",\"lattice_index_state\":" + jstr(ctx.lattice_index->reason) +
                       ",\"lattice_indexed_files\":" +
                       std::to_string(ctx.lattice_index->files) +
                       ",\"lattice_sync_ms\":" +
                       std::to_string(ctx.lattice_index->elapsed_ms);
            }
        } else {
            out += ",\"kg\":" + jstr("NODATA:no-live-kg");
        }
        out += ",\"spsc_ring\":" +
               (ctx.ring != nullptr ? ctx.ring->json() : jstr("NODATA:ring-absent")) +
               ",\"control_ledger\":" +
               (ctx.wal != nullptr ? jstr("READ_ONLY:" + ctx.wal->db_path())
                                   : jstr("NODATA:control-ledger-absent")) + "}";
        return read_ok(out);
    }

    if (tool == "harness_native_session_telemetry") {
        cyber::fleet::NativeSession session;
        std::string out = "{\"verdict\":\"OK:mcp-native-session\",\"mcp_hns_id\":" +
                          jstr(session.hns_id()) +
                          ",\"cli_subprocesses\":" +
                          std::to_string(session.cli_subprocesses_spawned()) +
                          ",\"effective_window\":" + std::to_string(session.effective_window()) +
                          ",\"used_tokens\":" + std::to_string(session.used_tokens()) +
                          ",\"compactions\":" + std::to_string(session.compaction_count());
        if (ctx.wal != nullptr) {
            cyber::storage::ReadOnlyConnection rd = ctx.wal->open_reader();
            int64_t sessions = 0, receipts = 0, turns = 0;
            std::string err;
            rd.query_int64("SELECT COUNT(*) FROM harness_native_session", sessions, &err);
            rd.query_int64("SELECT COUNT(*) FROM net_call_receipts", receipts, &err);
            rd.query_int64("SELECT COUNT(*) FROM session_turns", turns, &err);
            out += ",\"persisted_sessions\":" + std::to_string(sessions) +
                   ",\"persisted_receipts\":" + std::to_string(receipts) +
                   ",\"persisted_turns\":" + std::to_string(turns);
        } else {
            out += ",\"persisted\":" + jstr("NODATA:control-ledger-absent");
        }
        out += ",\"receipt_chain\":" + jstr("NODATA:no-turns-recorded") + "}";
        return read_ok(out);
    }

    if (tool == "harness_logs_tail") {
        if (ctx.projector == nullptr && ctx.wal == nullptr) {
            return read_nodata("no-event-log");
        }
        std::string out = "{\"verdict\":\"OK:logs-tail\"";
        if (ctx.projector != nullptr) {
            const auto resp = ctx.projector->query_intent(
                cyber::upgrade::ChatIntent::FLIGHT_RECORDER_TAIL);
            out += ",\"projector\":" + jstr(bounded_str(resp.body, 240));
        } else {
            out += ",\"projector\":" + jstr("NODATA:no-projector");
        }
        if (ctx.wal != nullptr) {
            cyber::storage::ReadOnlyConnection rd = ctx.wal->open_reader();
            std::vector<std::vector<std::string>> rows;
            std::string err;
            const int rc = query_rows_text(
                rd.raw(),
                "SELECT lamport_seq,event_kind,substr(payload_json,1,120) FROM events "
                "ORDER BY lamport_seq DESC LIMIT 5",
                3, rows, err, 5);
            out += ",\"event_tail\":[";
            for (size_t i = 0; i < rows.size(); ++i) {
                if (i > 0) out += ",";
                out += "{\"lamport_seq\":" + rows[i][0] + ",\"event_kind\":" + jstr(rows[i][1]) +
                       ",\"payload\":" + jstr(bounded_str(rows[i][2], 120)) + "}";
            }
            out += "],\"event_tail_status\":" +
                   jstr(rc == SQLITE_OK ? std::string("OK")
                                       : std::string("NODATA:event-tail-query-failed"));
        } else {
            out += ",\"event_tail\":" + jstr("NODATA:control-ledger-absent");
        }
        out += "}";
        return read_ok(out);
    }

    /* --------------------------------------------------- control flow --- */
    if (tool == "harness_rd_flow_status") {
        cyber::control::CpnFsm fsm;
        cyber::control::PhaseDagRegistry registry;
        size_t active_phases = 0;
        for (uint8_t i = 0; i < 7; ++i) {
            if (registry.get_phase_dag(static_cast<cyber::control::Phase>(i)).has_value()) {
                ++active_phases;
            }
        }
        const auto p0 = registry.get_phase_dag(cyber::control::Phase::P0_RECON);
        cyber::control::CyberneticGovernor governor;
        /* The MCP process has no supervisor counters, so the queueing inputs are
         * honestly unmeasured: evaluate_band1 keeps the fail-safe WIP floor and
         * reports NODATA instead of a guessed lambda/L. */
        cyber::control::QueueingSample queueing{};
        queueing.measured = false;
        queueing.nodata_reason = "NODATA:no-supervisor-counters-in-mcp-process";
        const auto reflex = governor.evaluate_band1(
            {cyber::core::get_process_rss_mib(), 0.0, 0.0}, queueing);
        const auto engine = cyber::control::owner_engine(cyber::control::Phase::P0_RECON);
        std::string out = "{\"verdict\":\"OK:cpn-fsm\",\"cpn_place\":" +
                          jstr(cyber::control::place_name(fsm.current_place())) +
                          ",\"phase\":" + jstr(cyber::control::phase_name(p0 ? p0->phase
                                                                          : cyber::control::Phase::P0_RECON)) +
                          ",\"engine\":" + jstr(engine == cyber::control::EngineId::ENGINE_A
                                                   ? "ENGINE_A" : "ENGINE_B") +
                          ",\"templates\":" +
                          std::to_string(registry.list_template_ids().size()) +
                          ",\"active_phases\":" + std::to_string(active_phases) +
                          ",\"p0_stages\":" + std::to_string(p0 ? p0->stages.size() : 0u) +
                          ",\"wip_cap\":" + std::to_string(reflex.wip_cap) +
                          ",\"rss_ceiling_breached\":" + jbool(reflex.rss_ceiling_breached) + "}";
        return read_ok(out);
    }

    /* ------------------------------------------------------ cognitive --- */
    if (tool == "harness_cognitive_status") {
        if (ctx.lattice == nullptr) return read_nodata("no-live-kg");
        const auto gnn = ctx.lattice->latest_gnn_output();
        if (gnn.heads.empty()) return read_nodata("no-gnn-output");
        double sum_seal = 0.0, sum_risk = 0.0;
        for (const auto& head : gnn.heads) {
            sum_seal += static_cast<double>(head.p_seal_q16);
            sum_risk += static_cast<double>(head.blast_risk_q16);
        }
        const double n = static_cast<double>(gnn.heads.size());
        const auto dc = cyber::cognitive::dispatch_counters();
        std::string out = "{\"verdict\":\"OK:cognitive-status\",\"gnn_nodes\":" +
                          std::to_string(gnn.heads.size()) +
                          ",\"rank_displacement\":" + std::to_string(gnn.rank_displacement) +
                          ",\"mean_p_seal_q16\":" + std::to_string(sum_seal / n) +
                          ",\"mean_blast_risk_q16\":" + std::to_string(sum_risk / n) +
                          ",\"dispatch\":{\"scalar\":" + std::to_string(dc.scalar_calls) +
                          ",\"avx2\":" + std::to_string(dc.avx2_calls) +
                          ",\"avx2_fallback\":" + std::to_string(dc.avx2_fallback_calls) + "}}";
        return read_ok(out);
    }

    if (tool == "harness_gnn_salience") {
        if (ctx.lattice == nullptr) return read_nodata("no-live-kg");
        const auto gnn = ctx.lattice->latest_gnn_output();
        if (gnn.heads.empty()) return read_nodata("no-gnn-output");
        const size_t top_n = std::min<size_t>(8, gnn.heads.size());
        std::vector<uint32_t> order(gnn.heads.size());
        for (uint32_t i = 0; i < order.size(); ++i) order[i] = i;
        std::partial_sort(order.begin(), order.begin() + static_cast<long>(top_n), order.end(),
                          [&](uint32_t a, uint32_t b) {
                              return gnn.heads[a].p_seal_q16 > gnn.heads[b].p_seal_q16;
                          });
        std::vector<std::string> names(top_n);
        ctx.lattice->with_read_lock([&](const cyber::kg::HyperKG& kg, const auto&, const auto&) {
            for (size_t i = 0; i < top_n; ++i) {
                const uint32_t id = order[i];
                if (id < kg.total_node_count()) names[i] = kg.node(id).qname;
            }
            return 0;
        });
        std::string out = "{\"verdict\":\"OK:gnn-salience\",\"top_k\":[";
        for (size_t i = 0; i < top_n; ++i) {
            if (i > 0) out += ",";
            out += "{\"node_id\":" + std::to_string(order[i]) +
                   ",\"qname\":" + jstr(bounded_str(names[i], 96)) +
                   ",\"p_seal_q16\":" + std::to_string(gnn.heads[order[i]].p_seal_q16) +
                   ",\"frontier_roi_q16\":" + std::to_string(gnn.heads[order[i]].frontier_roi_q16) +
                   ",\"sabotage_hotspot_q16\":" +
                   std::to_string(gnn.heads[order[i]].sabotage_hotspot_q16) + "}";
        }
        out += "]}";
        return read_ok(out);
    }

    /* --------------------------------------------------------- live KG --- */
    if (tool == "harness_kg_query") {
        if (ctx.lattice == nullptr) return read_nodata("no-live-kg");
        const std::string qname = args.get("qname", args.get("target", args.get("symbol")));
        const std::string cid   = args.get("cid");
        if (qname.empty() && cid.empty()) {
            return tool_fail(-32602, "Invalid params: kg_query requires qname, symbol or cid");
        }
        return ctx.lattice->with_read_lock(
            [&](const cyber::kg::HyperKG& kg, const auto&, const auto&) -> ToolExecResult {
                std::optional<uint32_t> id = !cid.empty() ? kg.find_by_cid(cid)
                                                          : kg.find_by_qname(qname);
                if (!id.has_value()) return read_nodata("kg-node-not-found");
                const cyber::kg::KgNode& node = kg.node(*id);
                std::string out = "{\"verdict\":\"OK:kg-hit\",\"node\":{\"id\":" +
                                  std::to_string(node.id) + ",\"cid\":" + jstr(node.cid) +
                                  ",\"kind\":" + jstr(node.kind) + ",\"name\":" + jstr(node.name) +
                                  ",\"qname\":" + jstr(bounded_str(node.qname, 160)) +
                                  ",\"path\":" + jstr(node.path) +
                                  ",\"mit_layer\":" + std::to_string(node.mit_layer) +
                                  ",\"token_cost\":" + std::to_string(node.token_cost) +
                                  ",\"tombstoned\":" + jbool(node.tombstoned) + "}}";
                return read_ok(out);
            });
    }

    if (tool == "harness_kg_gap_plan") {
        if (ctx.lattice == nullptr) return read_nodata("no-live-kg");
        return ctx.lattice->with_read_lock(
            [&](const cyber::kg::HyperKG& kg, const auto&, const auto&) -> ToolExecResult {
                const size_t n = kg.total_node_count();
                if (n == 0 || kg.live_node_count() == 0) return read_nodata("empty-kg");
                std::vector<uint32_t> degree(n, 0);
                for (const auto& e : kg.edges()) {
                    if (e.src < n) ++degree[e.src];
                    if (e.dst < n) ++degree[e.dst];
                }
                size_t isolated = 0, tombstoned = 0;
                std::string sample;
                for (size_t i = 0; i < n; ++i) {
                    if (kg.node(static_cast<uint32_t>(i)).tombstoned) {
                        ++tombstoned;
                        continue;
                    }
                    if (degree[i] == 0) {
                        if (isolated < 8) {
                            if (!sample.empty()) sample += ",";
                            sample += "{\"node_id\":" + std::to_string(i) +
                                      ",\"qname\":" +
                                      jstr(bounded_str(kg.node(static_cast<uint32_t>(i)).qname, 96)) +
                                      "}";
                        }
                        ++isolated;
                    }
                }
                std::string out = "{\"verdict\":\"OK:gap-plan\",\"live_nodes\":" +
                                  std::to_string(kg.live_node_count()) +
                                  ",\"isolated_nodes\":" + std::to_string(isolated) +
                                  ",\"tombstoned_nodes\":" + std::to_string(tombstoned) +
                                  ",\"plan\":[";
                if (isolated > 0) {
                    out += "{\"action\":\"connect-or-tombstone\",\"affected\":" +
                           std::to_string(isolated) + "}";
                }
                if (tombstoned > 0) {
                    if (isolated > 0) out += ",";
                    out += "{\"action\":\"compact-tombstones\",\"affected\":" +
                           std::to_string(tombstoned) + "}";
                }
                out += "],\"samples\":[" + sample + "]}";
                return read_ok(out);
            });
    }

    if (tool == "harness_architecture_blueprint") {
        if (ctx.lattice == nullptr) return read_nodata("no-live-kg");
        std::array<size_t, 8> layers{};
        ctx.lattice->with_read_lock([&](const cyber::kg::HyperKG& kg, const auto&, const auto&) {
            for (const auto& node : kg.nodes()) {
                if (node.tombstoned) continue;
                const size_t layer = std::min<size_t>(node.mit_layer, 7);
                ++layers[layer];
            }
            return 0;
        });
        std::string out = "{\"verdict\":\"OK:axiomatic-blueprint\",\"layers\":[";
        for (size_t i = 0; i < layers.size(); ++i) {
            if (i > 0) out += ",";
            out += "{\"layer\":" + std::to_string(i) + ",\"nodes\":" +
                   std::to_string(layers[i]) + "}";
        }
        out += "],\"authority_lattice\":[";
        for (uint8_t i = 0; i < 5; ++i) {
            if (i > 0) out += ",";
            out += jstr(cyber::tesseract::authority_plane_name(
                static_cast<cyber::tesseract::AuthorityPlane>(i)));
        }
        out += "],\"axiom_2_3\":" + jstr("MODEL:authority-non-amplification") +
               ",\"tesseract_generation\":" +
               std::to_string(ctx.lattice->tesseract_root().current_generation_id()) +
               ",\"active_dim\":" +
               std::to_string(ctx.lattice->tesseract_root().active_dimension()) + "}";
        return read_ok(out);
    }

    if (tool == "harness_multihop_query") {
        if (ctx.lattice == nullptr) return read_nodata("no-live-kg");
        const std::string target = args.get("target", args.get("cid", args.get("qname")));
        if (target.empty()) {
            return tool_fail(-32602, "Invalid params: multihop requires target/cid/qname");
        }
        long long requested_budget = 0; /* 0 = derive from the live model window */
        std::string err;
        if (!integer_arg(args, "token_budget", requested_budget, 0,
                         std::numeric_limits<long long>::max(), err)) {
            return tool_fail(-32602, err);
        }
        const TokenBudgetResolution budget = resolve_token_budget(
            static_cast<uint64_t>(requested_budget), ctx);
        const uint32_t bounded_budget = static_cast<uint32_t>(
            std::min<uint64_t>(budget.resolved, UINT32_MAX));
        const uint32_t hops = static_cast<uint32_t>(
            std::clamp<int>(static_cast<int>(args.get_number("max_hops", 5.0)), 1, 5));
        return ctx.lattice->with_write_lock(
            [&](cyber::kg::HyperKG& kg, const auto&, const auto&) -> ToolExecResult {
                std::string cid = target;
                if (!kg.find_by_cid(cid).has_value()) {
                    const auto by_qname = kg.find_by_qname(target);
                    if (!by_qname.has_value()) return read_nodata("kg-node-not-found");
                    cid = kg.node(*by_qname).cid;
                }
                cyber::cognitive::MultiHopCognitiveEngine engine;
                const auto res = engine.retrieve(kg, cid, bounded_budget, hops);
                size_t antibodies = res.planes.crash_antibodies.size();
                size_t bridges    = res.planes.external_bridges.size();
                size_t proofs     = res.planes.proof_pack.size();
                std::string out = "{\"verdict\":\"OK:multihop\",\"target_cid\":" +
                                  jstr(res.target_cid) +
                                  ",\"max_hops\":" + std::to_string(res.max_hops) +
                                  ",\"planes_active\":" + std::to_string(res.planes_active) +
                                  ",\"kg_nodes\":" + std::to_string(res.planes.kg_nodes.size()) +
                                  ",\"crash_antibodies\":" + std::to_string(antibodies) +
                                  ",\"external_bridges\":" + std::to_string(bridges) +
                                  ",\"proof_pack\":" + std::to_string(proofs) +
                                  ",\"v49_ok\":" + jbool(res.planes.blast_radius.v49_ok) +
                                  ",\"tokens_used\":" + std::to_string(res.tokens_used) +
                                  ",\"token_budget\":" + std::to_string(res.token_budget) +
                                  ",\"token_budget_requested\":" +
                                  std::to_string(budget.requested) +
                                  ",\"token_budget_floor\":" + std::to_string(budget.floor) +
                                  ",\"token_budget_ceiling\":" +
                                  std::to_string(budget.ceiling) +
                                  ",\"token_budget_source\":" + jstr(budget.source) +
                                  ",\"token_budget_adjustment\":" +
                                  jstr(budget.adjustment) +
                                  ",\"sha256_pin\":" + jstr(res.sha256_pin) +
                                  ",\"folded_context\":" +
                                  jstr(bounded_str(res.folded_context, 480)) + "}";
                return read_ok(out);
            });
    }

    if (tool == "harness_reasoning_query") {
        cyber::cognitive::RelationAlgebra139 algebra;
        auto resolve = [&](const std::string& token) -> std::optional<uint16_t> {
            if (token.empty()) return static_cast<uint16_t>(0);
            if (const auto found = algebra.find_relation(token); found.has_value()) return *found;
            char* end = nullptr;
            const long value = std::strtol(token.c_str(), &end, 10);
            if (end != nullptr && *end == '\0' && value >= 0 &&
                value < static_cast<long>(algebra.relation_count())) {
                return static_cast<uint16_t>(value);
            }
            return std::nullopt;
        };
        const auto r1 = resolve(args.get("relation_a", args.get("a")));
        const auto r2 = resolve(args.get("relation_b", args.get("b")));
        if (!r1.has_value() || !r2.has_value()) {
            return tool_fail(-32602, "Invalid params: unknown relation name or id");
        }
        cyber::cognitive::Bitboard139 ab;
        ab.set(*r1);
        cyber::cognitive::Bitboard139 bc;
        bc.set(*r2);
        const auto proof = algebra.reason_deduce(ab, bc);
        std::string out = "{\"verdict\":\"OK:reasoning\",\"relation_count\":" +
                          std::to_string(algebra.relation_count()) +
                          ",\"relation_a\":" + jstr(algebra.meta(*r1).name) +
                          ",\"relation_b\":" + jstr(algebra.meta(*r2).name) +
                          ",\"mode\":\"DEDUCE\"" +
                          ",\"derived_popcount\":" +
                          std::to_string(proof.derived_relations.popcount()) +
                          ",\"valid\":" + jbool(proof.valid) +
                          ",\"proof_steps\":[";
        for (size_t i = 0; i < proof.proof_steps.size(); ++i) {
            if (i > 0) out += ",";
            out += jstr(proof.proof_steps[i]);
        }
        out += "],\"sha256_pin\":" + jstr(proof.sha256_pin) + "}";
        return read_ok(out);
    }

    /* ------------------------------------------------------- metrology --- */
    if (tool == "harness_l1_nodata") {
        if (ctx.wal == nullptr) return read_nodata("no-eye-cell-store");
        cyber::storage::ReadOnlyConnection rd = ctx.wal->open_reader();
        std::vector<std::vector<std::string>> rows;
        std::string err;
        const int rc = query_rows_text(
            rd.raw(),
            "SELECT cell_id,layer,family,evidence_state,nodata_reason FROM eye_cells "
            "WHERE evidence_state IN ('NODATA','NO_PRODUCER') ORDER BY cell_id LIMIT 8",
            5, rows, err, 8);
        if (rc != SQLITE_OK) return read_nodata("eye-cell-query-failed");
        int64_t total = 0;
        std::string qerr;
        rd.query_int64(
            "SELECT COUNT(*) FROM eye_cells WHERE evidence_state IN ('NODATA','NO_PRODUCER')",
            total, &qerr);
        std::string tasks;
        for (const auto& row : rows) {
            cyber::metrology::EyeEngine eye({row[1]}, {row[2]}, "");
            cyber::metrology::MetricRow metric;
            metric.metric = row[1] + "." + row[2];
            metric.verdict = (row[3] == "NO_PRODUCER")
                                 ? std::string("NO_PRODUCER")
                                 : (row[4].empty() ? std::string("NODATA:unspecified") : row[4]);
            eye.record_metric(row[1], row[2], metric, "");
            for (const auto& task : eye.mint_nodata_repair_tasks()) {
                if (!tasks.empty()) tasks += ",";
                tasks += "{\"task_id\":" + jstr(task.task_id) +
                         ",\"kind\":" + jstr(task.kind) +
                         ",\"closing_cmd\":" + jstr(task.closing_cmd) + "}";
            }
        }
        const std::string out = "{\"verdict\":\"OK:l1-nodata\",\"open_cells\":" +
                               std::to_string(total) + ",\"repair_tasks\":[" + tasks + "]}";
        return read_ok(out);
    }

    /* ----------------------------------------------------------- guards --- */
    if (tool == "harness_guard_sandbox") {
        const int abi = cyber::sandbox::query_landlock_abi_version();
        const std::string overlay =
            cyber::sandbox::validate_mount_request("overlayfs", "/tmp/cyber-overlay-probe");
        const bool overlay_banned = overlay == "RED:OVERLAYFS_BANNED";
        std::string verdict = "NODATA:landlock-abi-below-6";
        if (!overlay_banned) {
            verdict = "RED:overlayfs-allowed";
        } else if (abi >= 6) {
            verdict = "OK:landlock-abi6+overlayfs-banned";
        }
        const std::string out = "{\"verdict\":" + jstr(verdict) +
                                ",\"landlock_abi\":" + std::to_string(abi) +
                                ",\"overlayfs\":" + jstr(overlay) +
                                ",\"overlayfs_allowed\":false" +
                                ",\"ficlone\":" + jstr("NODATA:ficlone-not-exercised") + "}";
        return read_ok(out);
    }

    if (tool == "harness_guard_fleet_bars") {
        const auto& bars = cyber::adapter::universal_frontier_bars();
        std::string out = "{\"verdict\":\"OK:frontier-bars\",\"universal_bars\":" +
                          std::to_string(bars.size());
        if (ctx.wal != nullptr) {
            cyber::storage::ReadOnlyConnection rd = ctx.wal->open_reader();
            int64_t persisted = 0;
            std::string err;
            rd.query_int64("SELECT COUNT(*) FROM frontier_bars", persisted, &err);
            out += ",\"persisted_bars\":" + std::to_string(persisted);
        } else {
            out += ",\"persisted_bars\":" + jstr("NODATA:control-ledger-absent");
        }
        out += ",\"sample\":[";
        const size_t shown = std::min<size_t>(bars.size(), 8);
        for (size_t i = 0; i < shown; ++i) {
            if (i > 0) out += ",";
            out += "{\"metric_id\":" + jstr(bars[i].metric_id) +
                   ",\"direction\":" + jstr(bars[i].direction) +
                   ",\"t2_frontier\":" + std::to_string(bars[i].t2_frontier) + "}";
        }
        out += "]}";
        return read_ok(out);
    }

    if (tool == "harness_guard_chaos") {
        cyber::cognitive::RlsCognitiveController rls;
        const cyber::cognitive::RlsCognitiveController::FeatureVecQ16 features{
            1000, -500, 250, 0, 64, -32, 8, 1};
        const auto predictions = rls.predict(features);
        const auto hints = rls.emit_preventive_hints(predictions);
        cyber::control::EntropyLoopGuard loop;
        bool collapsed = false;
        const std::string block(32, 'x');
        for (int i = 0; i < 14; ++i) {
            if (loop.observe_block(block)) collapsed = true;
        }
        std::string out = "{\"verdict\":\"OK:chaos-probes-executed\",\"failure_modes\":" +
                          std::to_string(cyber::cognitive::RlsCognitiveController::kNumFailureModes) +
                          ",\"preventive_hints\":" + std::to_string(hints.size()) +
                          ",\"top_hints\":[";
        const size_t shown = std::min<size_t>(hints.size(), 8);
        for (size_t i = 0; i < shown; ++i) {
            if (i > 0) out += ",";
            out += "{\"mode\":" + jstr(hints[i].mode_name) +
                   ",\"risk_q16\":" + std::to_string(hints[i].predicted_risk_q16) +
                   ",\"action\":" + jstr(hints[i].action_hint) + "}";
        }
        out += "],\"entropy_loop_collapsed\":" + jbool(collapsed) +
               ",\"entropy_low_repeats\":" +
               std::to_string(loop.consecutive_low_entropy_repeats()) + "}";
        return read_ok(out);
    }

    if (tool == "harness_guard_wal") {
        if (ctx.wal == nullptr) return read_nodata("control-ledger-absent");
        const uint64_t wal_bytes = ctx.wal->wal_size_bytes();
        const uint64_t ceiling   = cyber::storage::AsyncWalWriter::kWalHardCeilingBytes;
        const uint64_t busy      = ctx.wal->busy_error_count();
        const bool within        = wal_bytes <= ceiling;
        const std::string out = "{\"verdict\":" +
                                jstr(within ? "OK:wal-within-ceiling" : "RED:wal-over-ceiling") +
                                ",\"wal_bytes\":" + std::to_string(wal_bytes) +
                                ",\"hard_ceiling_bytes\":" + std::to_string(ceiling) +
                                ",\"commits\":" + std::to_string(ctx.wal->commit_count()) +
                                ",\"checkpoints\":" +
                                std::to_string(ctx.wal->checkpoint_count()) +
                                ",\"busy_errors\":" + std::to_string(busy) +
                                ",\"busy_ceiling_ok\":" + jbool(busy == 0) +
                                ",\"durability\":" +
                                jstr("NODATA:no-crash-injection-in-process") + "}";
        return read_ok(out);
    }

    if (tool == "harness_guard_rss") {
        const auto snapshot = cyber::resources::read_memory_snapshot();
        const double rss_mib = cyber::core::get_process_rss_mib();
        const double ceiling = cyber::control::kRssCeilingMib;
        const bool breached  = rss_mib > ceiling;
        std::string nodata_fields;
        for (uint8_t i = 0; static_cast<size_t>(i) + 1 < cyber::resources::kMemoryFieldCount; ++i) {
            const auto field = static_cast<cyber::resources::HwField>(i + 1);
            if (snapshot.field_nodata(field)) {
                if (!nodata_fields.empty()) nodata_fields += ",";
                nodata_fields += jstr(memory_field_name(field));
            }
        }
        std::string out = "{\"verdict\":" +
                          jstr(breached ? "RED:rss-ceiling-breached"
                                        : "OK:rss-within-envelope") +
                          ",\"rss_mib\":" + std::to_string(rss_mib) +
                          ",\"ceiling_mib\":" + std::to_string(ceiling) +
                          ",\"vm_size_bytes\":" + std::to_string(snapshot.vm_size_bytes) +
                          ",\"available_bytes\":" + std::to_string(snapshot.available_bytes) +
                          ",\"cgroup_current_bytes\":" +
                          std::to_string(snapshot.cgroup_current_bytes) +
                          ",\"cgroup_max_bytes\":" + std::to_string(snapshot.cgroup_max_bytes) +
                          ",\"psi_some_avg10\":" + std::to_string(snapshot.psi_some_avg10) +
                          ",\"nodata_fields\":[" + nodata_fields + "]}";
        return read_ok(out);
    }

    if (tool == "harness_guard_regex_kg") {
        static constexpr const char* kKgSources[] = {
            "include/cyber/kg.hpp",        "include/cyber/live_kg.hpp",
            "include/cyber/hpc_kg.hpp",    "include/cyber/tesseract.hpp",
            "src/kg/ast_ingestor.cpp",     "src/kg/hyper_kg.cpp",
            "src/kg/live_lattice.cpp",     "src/kg/tesseract_root.cpp",
            "src/kg/hpc_mem_io_ingestor.cpp", "src/kg/rdf_projection.cpp",
        };
        std::vector<std::string> snippets;
        size_t scanned = 0;
        for (const char* rel : kKgSources) {
            std::string text;
            if (read_text_file(ctx.repo_root + "/" + rel, text)) {
                snippets.push_back(std::move(text));
                ++scanned;
            }
        }
        if (snippets.empty()) return read_nodata("kg-sources-unreadable");
        const auto rep = cyber::assurance::G0RatchetSuite::check_zero_regex_kg(snippets);
        const std::string out = "{\"verdict\":" +
                                jstr(rep.passed ? "OK:zero-regex-kg" : "RED:regex-in-kg") +
                                ",\"status\":" + jstr(rep.status) +
                                ",\"files_scanned\":" + std::to_string(scanned) +
                                ",\"detail\":" + jstr(bounded_str(rep.detail, 240)) + "}";
        return read_ok(out);
    }

    /* --------------------------------------------------- phase DAG/read --- */
    if (tool == "harness_phase_dag_get") {
        cyber::control::PhaseDagRegistry registry;
        const std::string token = to_upper(args.get("phase", "P0"));
        const auto phase = parse_phase_token(token);
        if (!phase.has_value()) {
            return tool_fail(-32602, "Invalid params: phase must be P0..P6");
        }
        const auto dag = registry.get_phase_dag(*phase);
        if (!dag.has_value()) {
            return read_nodata("phase-dag-not-active:" + token);
        }
        std::string out = "{\"verdict\":\"OK:phase-dag\",\"phase\":" +
                          jstr(cyber::control::phase_name(dag->phase)) +
                          ",\"enabled\":" + jbool(dag->enabled) +
                          ",\"loop_depth\":" + std::to_string(dag->loop_depth) +
                          ",\"semver\":" + jstr(dag->semver) +
                          ",\"stages\":[";
        for (size_t i = 0; i < dag->stages.size(); ++i) {
            if (i > 0) out += ",";
            out += "{\"name\":" + jstr(dag->stages[i].name) + ",\"depends_on\":[";
            for (size_t d = 0; d < dag->stages[i].depends_on.size(); ++d) {
                if (d > 0) out += ",";
                out += jstr(dag->stages[i].depends_on[d]);
            }
            out += "],\"enabled\":" + jbool(dag->stages[i].enabled) + "}";
        }
        out += "],\"templates\":[";
        const auto ids = registry.list_template_ids();
        for (size_t i = 0; i < ids.size(); ++i) {
            if (i > 0) out += ",";
            out += jstr(ids[i]);
        }
        out += "]}";
        return read_ok(out);
    }

    /* ---------------------------------------------------- memory surface --- */
    if (tool == cyber::ingest::kMcpMemoryIngestTool) {
        const std::string out = args.get(
            "out", ctx.client ? ctx.client->memory_store
                              : std::string(".cyber/memory/agent_memory.db"));
        std::vector<std::string> extra;
        if (args.has("store")) extra.push_back(args.get("store"));
        std::string derr;
        const auto sources =
            extra.empty() ? cyber::ingest::discover_agent_dbs({}, &derr)
                          : cyber::ingest::discover_agent_dbs_at(extra, &derr);
        std::string ierr;
        const auto st = cyber::ingest::ingest(sources, out, &ierr);
        if (!ierr.empty()) return tool_fail(-32001, ierr);
        std::string j = "{\"verdict\":\"OK:memory-ingest\",\"store\":" + jstr(out) +
                        ",\"dbs\":" + std::to_string(st.dbs) +
                        ",\"sessions\":" + std::to_string(st.sessions) +
                        ",\"records\":" + std::to_string(st.records) +
                        ",\"duplicates\":" + std::to_string(st.duplicates) +
                        ",\"redacted\":" + std::to_string(st.redacted) +
                        ",\"per_source\":{";
        bool first = true;
        for (const auto& [name, n] : st.per_source) {
            if (!first) j += ",";
            first = false;
            j += jstr(name) + ":" + std::to_string(n);
        }
        j += "},\"nodata_count\":" + std::to_string(st.nodata.size());
        if (args.has("fold")) {
            const std::string fold_dir = args.get("fold");
            cyber::ingest::FoldFilter filter;
            filter.include_tool      = args.get("include_tool") == "true";
            filter.include_reasoning = args.get("include_reasoning") == "true";
            size_t written = 0;
            std::string ferr;
            const bool ok = cyber::ingest::fold_into_project_memory(
                out, fold_dir, &written, &ferr, filter);
            j += ",\"fold\":{\"dir\":" + jstr(fold_dir) +
                 ",\"projects\":" + std::to_string(written) +
                 ",\"ok\":" + jbool(ok) + ",\"reason\":" + jstr(ferr) + "}";
        }
        j += "}";
        return read_ok(j);
    }

    if (tool == cyber::ingest::kMcpMemoryStatsTool) {
        const std::string store = args.get(
            "store", ctx.client ? ctx.client->memory_store : std::string());
        if (store.empty()) return tool_fail(-32602, "Invalid params: store is required");
        cyber::ingest::MemoryStats st;
        std::string serr;
        if (!cyber::ingest::memory_stats(store, &st, &serr)) {
            return tool_fail(-32001, serr);
        }
        std::string j = "{\"verdict\":\"OK:memory-stats\",\"store\":" + jstr(store) +
                        ",\"records\":" + std::to_string(st.records) +
                        ",\"projects\":" + std::to_string(st.projects) +
                        ",\"sessions\":" + std::to_string(st.sessions) +
                        ",\"sources\":" + std::to_string(st.sources) +
                        ",\"quarantined\":" + std::to_string(st.quarantined) +
                        ",\"first_ts\":" + std::to_string(st.first_ts) +
                        ",\"last_ts\":" + std::to_string(st.last_ts) + ",\"per_kind\":{";
        bool first = true;
        for (const auto& [k, n] : st.per_kind) {
            if (!first) j += ",";
            first = false;
            j += jstr(k) + ":" + std::to_string(n);
        }
        j += "}}";
        return read_ok(j);
    }

    if (tool == cyber::ingest::kMcpMemoryQueryTool) {
        const std::string store = args.get(
            "store", ctx.client ? ctx.client->memory_store : std::string());
        if (store.empty()) return tool_fail(-32602, "Invalid params: store is required");
        cyber::ingest::MemoryQuery q;
        q.project = args.get("project");
        q.kind    = args.get("kind");
        q.role    = args.get("role");
        /* Never unbounded: the requested limit is honoured up to a hard cap,
         * one extra row is read to detect truncation, and an over-cap result
         * is reported with truncated:true instead of being silently cut. */
        const long long requested = args.has_number("limit")
                                        ? static_cast<long long>(args.get_number("limit"))
                                        : 100;
        if (requested < 0) return tool_fail(-32602, "Invalid params: limit must be non-negative");
        const size_t cap =
            row_cap_from_env("CYBER_MCP_MEMORY_QUERY_CAP", kDefaultMemoryQueryRowCap);
        const size_t effective = std::min<size_t>(static_cast<size_t>(requested), cap);
        q.limit = effective + 1;
        std::vector<cyber::ingest::MemoryRecord> rows;
        std::string qerr;
        if (!cyber::ingest::query_records(store, q, &rows, &qerr)) {
            return tool_fail(-32001, qerr);
        }
        const bool truncated = rows.size() > effective;
        if (truncated) rows.resize(effective);
        std::string j = "{\"verdict\":\"OK:memory-query\",\"store\":" + jstr(store) +
                        ",\"hits\":" + std::to_string(rows.size()) +
                        ",\"limit\":" + std::to_string(effective) +
                        ",\"truncated\":" + jbool(truncated) + ",\"records\":[";
        for (size_t i = 0; i < rows.size(); ++i) {
            if (i > 0) j += ",";
            const auto& r = rows[i];
            j += "{\"project\":" + jstr(r.project_root) + ",\"source\":" + jstr(r.source) +
                 ",\"session\":" + jstr(r.session_id) + ",\"role\":" + jstr(r.role) +
                 ",\"kind\":" + jstr(r.kind) + ",\"ts_ms\":" + std::to_string(r.ts_ms) +
                 ",\"chars\":" + std::to_string(r.text.size()) +
                 ",\"sha\":" + jstr(r.sha256) + "}";
        }
        j += "]}";
        return read_ok(j);
    }

    /* ---------------------------------------------------- research phase --- */
    if (tool == "harness_research_phase") {
        cyber::research::Options options;
        /* ctx.repo_root is "." unless cyber-mcp was started with --repo, so the
         * default matches the documented harness_root default. */
        options.harness_root = args.get("harness_root", ctx.repo_root);
        options.workspace_db = args.get("workspace_db");
        const std::string proposer_mode = args.get("proposer");
        if (proposer_mode == "subq") {
            /* The proposer only proposes: invent() still measures, critiques
             * and dedupes, and the phase still refuses out-of-scope targets. */
            options.proposer = cyber::invent::make_subq_proposer("");
        } else if (!proposer_mode.empty() && proposer_mode != "off") {
            return tool_fail(-32602, "Invalid params: proposer must be subq or off");
        }
        if (args.has("max_sources")) {
            const std::string token = args.raw.at("max_sources");
            char* end = nullptr;
            const long long value = std::strtoll(token.c_str(), &end, 10);
            if (token.empty() || end == nullptr || *end != '\0' || value < 0) {
                return tool_fail(
                    -32602, "Invalid params: max_sources must be a non-negative integer");
            }
            options.max_sources = static_cast<std::size_t>(value);
        }
        std::string err;
        const cyber::research::PhaseResult result = cyber::research::run(options, &err);
        std::string nodata = result.nodata;
        if (nodata.empty() && !err.empty()) nodata = err;
        /* A partial phase is never success: the library's own ok AND an empty
         * NODATA set are both required. */
        const bool ok = result.ok && nodata.empty();
        const bool want_json =
            !args.has("json") ||
            (args.raw.at("json") != "false" && args.raw.at("json") != "0");
        std::string out = "{\"ok\":" + jbool(ok) +
                          ",\"nodata\":" + jstr(nodata) +
                          ",\"sources\":" + std::to_string(result.sources) +
                          ",\"records\":" + std::to_string(result.records) +
                          ",\"sessions\":" + std::to_string(result.sessions) +
                          ",\"projects_folded\":" + std::to_string(result.projects_folded) +
                          ",\"mag_nodes\":" + std::to_string(result.mag_nodes) +
                          ",\"mag_edges\":" + std::to_string(result.mag_edges) +
                          ",\"macro_plans\":" + std::to_string(result.macro_plans) +
                          ",\"subsystem_plans\":" + std::to_string(result.subsystem_plans) +
                          ",\"ledger_sha\":" + jstr(result.ledger_sha);
        /* The MCP transport is always JSON; json=false only adds the
         * human-readable summary the CLI prints in its non-JSON mode. */
        if (!want_json) {
            out += ",\"summary\":" + jstr(
                "research_phase ok=" + std::string(ok ? "1" : "0") +
                " sources=" + std::to_string(result.sources) +
                " records=" + std::to_string(result.records) +
                " mag=" + std::to_string(result.mag_nodes) + "/" +
                std::to_string(result.mag_edges) +
                " nodata=" + nodata);
        }
        out += "}";
        return read_ok(out);
    }

    if (tool == "harness_axiomatic_design") {
        if (ctx.lattice == nullptr) return read_nodata("no-live-kg");
        return ctx.lattice->with_write_lock(
            [&](cyber::kg::HyperKG& kg, const auto&, const auto&) -> ToolExecResult {
                const size_t n = kg.total_node_count();
                if (n == 0) return read_nodata("empty-kg");
                size_t edges_checked = 0, violations = 0;
                std::string samples;
                for (const auto& e : kg.edges()) {
                    if (e.src >= n || e.dst >= n) continue;
                    if (kg.node(e.src).tombstoned || kg.node(e.dst).tombstoned) continue;
                    ++edges_checked;
                    const uint8_t src_layer = kg.node(e.src).mit_layer;
                    const uint8_t dst_layer = kg.node(e.dst).mit_layer;
                    if (src_layer < dst_layer) {
                        if (violations < 8) {
                            if (!samples.empty()) samples += ",";
                            samples += "{\"src\":" + std::to_string(e.src) +
                                       ",\"dst\":" + std::to_string(e.dst) +
                                       ",\"src_layer\":" + std::to_string(src_layer) +
                                       ",\"dst_layer\":" + std::to_string(dst_layer) + "}";
                        }
                        ++violations;
                    }
                }
                uint32_t root = 0;
                for (size_t i = 0; i < n; ++i) {
                    if (!kg.node(static_cast<uint32_t>(i)).tombstoned) {
                        root = static_cast<uint32_t>(i);
                        break;
                    }
                }
                const auto blast = kg.counterfactual_blast_radius_avx2(root, 3);
                const std::string out =
                    "{\"verdict\":" +
                    jstr(violations == 0 ? "OK:v49-lower-triangular"
                                         : "RED:v49-layer-inversion") +
                    ",\"edges_checked\":" + std::to_string(edges_checked) +
                    ",\"violations\":" + std::to_string(violations) +
                    ",\"blast_v49_ok\":" + jbool(blast.v49_ok) +
                    ",\"blast_nodes\":" + std::to_string(blast.impacted_nodes.size()) +
                    ",\"samples\":[" + samples + "]}";
                return read_ok(out);
            });
    }

    if (tool == "harness_failure_analytics") {
        std::string out = "{\"verdict\":\"OK:failure-analytics\",\"taxonomy\":[";
        for (uint8_t i = 0; i < cyber::cognitive::RlsCognitiveController::kNumFailureModes; ++i) {
            if (i > 0) out += ",";
            out += "{\"mode\":" +
                   jstr(cyber::cognitive::RlsCognitiveController::failure_mode_name(i)) +
                   ",\"preventive\":" +
                   jstr(cyber::cognitive::RlsCognitiveController::preventive_action_for(i)) + "}";
        }
        out += "]";
        size_t kg_antibodies = 0;
        if (ctx.lattice != nullptr) {
            ctx.lattice->with_read_lock([&](const cyber::kg::HyperKG& kg, const auto&, const auto&) {
                for (const auto& node : kg.nodes()) {
                    if (node.tombstoned) continue;
                    kg_antibodies += kg.get_antibodies_for_cid(node.cid).size();
                }
                return 0;
            });
            out += ",\"kg_antibodies\":" + std::to_string(kg_antibodies);
        } else {
            out += ",\"kg_antibodies\":" + jstr("NODATA:no-live-kg");
        }
        if (ctx.wal != nullptr) {
            cyber::storage::ReadOnlyConnection rd = ctx.wal->open_reader();
            int64_t antibodies = 0, blocks = 0, findings = 0;
            std::string err;
            rd.query_int64("SELECT COUNT(*) FROM crash_antibodies", antibodies, &err);
            rd.query_int64("SELECT COUNT(*) FROM sabotage_blocks", blocks, &err);
            rd.query_int64("SELECT COUNT(*) FROM gan_findings", findings, &err);
            out += ",\"persisted_antibodies\":" + std::to_string(antibodies) +
                   ",\"sabotage_blocks\":" + std::to_string(blocks) +
                   ",\"gan_findings\":" + std::to_string(findings);
        } else {
            out += ",\"persisted\":" + jstr("NODATA:control-ledger-absent");
        }
        out += "}";
        return read_ok(out);
    }

    /* --------------------------------------------------------- planning --- */
    if (tool == "harness_mcts_plan") {
        if (ctx.lattice == nullptr) return read_nodata("no-live-kg");
        const uint32_t simulations = static_cast<uint32_t>(
            std::clamp<int>(static_cast<int>(args.get_number("simulations", 64.0)), 1, 512));
        const uint32_t max_depth = static_cast<uint32_t>(
            std::clamp<int>(static_cast<int>(args.get_number("max_depth", 3.0)), 1, 4));
        const std::string root_token = args.get("root", args.get("target"));
        const auto gnn = ctx.lattice->latest_gnn_output();
        return ctx.lattice->with_write_lock(
            [&](cyber::kg::HyperKG& kg, const auto&, const auto&) -> ToolExecResult {
                if (kg.total_node_count() == 0) return read_nodata("empty-kg");
                kg.rebuild_csr();
                uint32_t root = 0;
                if (!root_token.empty()) {
                    auto id = kg.find_by_cid(root_token);
                    if (!id.has_value()) {
                        const auto by_qname = kg.find_by_qname(root_token);
                        if (!by_qname.has_value()) return read_nodata("kg-node-not-found");
                        id = by_qname;
                    }
                    root = *id;
                } else {
                    for (size_t i = 0; i < kg.total_node_count(); ++i) {
                        if (!kg.node(static_cast<uint32_t>(i)).tombstoned) {
                            root = static_cast<uint32_t>(i);
                            break;
                        }
                    }
                }
                cyber::cognitive::GNNPUCTMCTS mcts;
                auto expand = [&](uint64_t state, uint32_t) {
                    std::vector<cyber::cognitive::MctsAction> actions;
                    const uint32_t u = static_cast<uint32_t>(state - 1);
                    if (u < kg.total_node_count()) {
                        for (uint32_t e = kg.csr_offsets()[u];
                             e < kg.csr_offsets()[u + 1] && actions.size() < 8u; ++e) {
                            const uint32_t v = kg.csr_targets()[e];
                            const double prior =
                                (v < gnn.heads.size())
                                    ? static_cast<double>(gnn.heads[v].p_seal_q16) /
                                          static_cast<double>(cyber::cognitive::kOneQ16)
                                    : 0.0;
                            actions.push_back({v, v, prior});
                        }
                    }
                    if (actions.empty()) actions.push_back({u, u, 1.0});
                    double sum = 0.0;
                    for (const auto& action : actions) sum += action.prior_prob;
                    if (sum <= 0.0) {
                        for (auto& action : actions) {
                            action.prior_prob = 1.0 / static_cast<double>(actions.size());
                        }
                    } else {
                        for (auto& action : actions) action.prior_prob /= sum;
                    }
                    return actions;
                };
                auto step = [](uint64_t, uint32_t action_id) -> uint64_t {
                    return static_cast<uint64_t>(action_id) + 1u;
                };
                auto evaluate = [&](uint64_t state, uint32_t) -> double {
                    const uint32_t u = static_cast<uint32_t>(state - 1);
                    if (u >= gnn.heads.size()) return 0.0;
                    return static_cast<double>(gnn.heads[u].p_seal_q16) /
                           static_cast<double>(cyber::cognitive::kOneQ16);
                };
                const auto result = mcts.search(
                    static_cast<uint64_t>(root) + 1u, simulations, max_depth,
                    expand, step, evaluate);
                const std::string out =
                    "{\"verdict\":\"OK:mcts-plan\",\"root\":" + std::to_string(root) +
                    ",\"simulations\":" + std::to_string(result.total_simulations) +
                    ",\"max_depth\":" + std::to_string(max_depth) +
                    ",\"transposition_hits\":" +
                    std::to_string(result.transposition_hits) +
                    ",\"best_action\":" + std::to_string(result.best_action_id) +
                    ",\"best_q\":" + std::to_string(result.best_q_value) +
                    ",\"root_actions\":" + std::to_string(result.action_stats.size()) +
                    ",\"qhd\":" + jstr("NODATA:no-partition-input") +
                    ",\"argon_plus\":" + jstr("NODATA:no-axis-input") + "}";
                return read_ok(out);
            });
    }

    return tool_fail(-32601, "Tool not found: " + std::string(tool));
}

[[maybe_unused]] std::string extract_json_string(const std::string& line, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    size_t pos = line.find(needle);
    if (pos == std::string::npos) return "";
    pos = line.find(':', pos + needle.size());
    if (pos == std::string::npos) return "";
    size_t q1 = line.find('"', pos + 1);
    if (q1 == std::string::npos) return "";
    size_t q2 = line.find('"', q1 + 1);
    if (q2 == std::string::npos) return "";
    return line.substr(q1 + 1, q2 - q1 - 1);
}

[[maybe_unused]] std::string extract_id_token(const std::string& line) {
    size_t pos = line.find("\"id\"");
    if (pos == std::string::npos) return "null";
    pos = line.find(':', pos + 4);
    if (pos == std::string::npos) return "null";
    ++pos;
    while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
    if (pos >= line.size()) return "null";
    if (line[pos] == '"') {
        size_t end = line.find('"', pos + 1);
        return (end != std::string::npos) ? line.substr(pos, end - pos + 1) : "null";
    }
    size_t end = pos;
    while (end < line.size() && (std::isdigit(static_cast<unsigned char>(line[end])) || line[end] == '-')) ++end;
    return line.substr(pos, end - pos);
}

/* =========================================================================
 * JSON-RPC 2.0 REQUEST VALIDATION (Plan 23 REQ-A23-01/18, CW_A23_PARSER_SUBSTRING).
 *
 * The retired scanner searched for `"method"` / `"id"` substrings anywhere in
 * the line, so a string argument that merely looked like a method could
 * misroute a call. Here the whole line is parsed once by cyber::json (strict
 * RFC 8259, duplicate keys rejected), then every field is read by exact
 * top-level member name and kind. A method name inside a string value is just
 * data.
 * ========================================================================= */

enum class RpcIdState { Absent, Present, Invalid };

RpcIdState rpc_id_token(const cyber::json::Value& request, std::string& out) {
    const cyber::json::Value* id = request.find("id");
    if (id == nullptr) {
        out = "null";
        return RpcIdState::Absent;
    }
    switch (id->kind) {
        case cyber::json::Value::Kind::String:
        case cyber::json::Value::Kind::Number:
        case cyber::json::Value::Kind::Null:
            break;
        default:
            return RpcIdState::Invalid;
    }
    if (!cyber::json::serialize(*id, &out)) return RpcIdState::Invalid;
    return RpcIdState::Present;
}

/* `params`, when present, must be a structured value (object or array). */
bool rpc_params(const cyber::json::Value& request, const cyber::json::Value*& params) {
    params = request.find("params");
    if (params == nullptr) return true;
    return params->kind == cyber::json::Value::Kind::Object ||
           params->kind == cyber::json::Value::Kind::Array;
}

/* Exact member lookup: `params.<key>` first (the MCP shape), then the request
 * top level (legacy callers). Never a substring search. */
const cyber::json::Value* rpc_member(const cyber::json::Value& request,
                                     const cyber::json::Value* params,
                                     std::string_view key) {
    if (params != nullptr && params->kind == cyber::json::Value::Kind::Object) {
        if (const cyber::json::Value* v = params->find(key)) return v;
    }
    return request.find(key);
}

/* =========================================================================
 * BoR task-scoped tool menu (Plan 33 REQ-33-19, REQ-43-06 bridge).
 *
 * `tools/list` keeps its full advertisement when no task is supplied. With a
 * task (params.task / params.scope / $CYBER_MCP_TOOL_TASK) the advertised set
 * is the deterministic BoR shortlist from fog_context: bounded by max_tools
 * (params.max_tools, default 24, hard cap 64), never the full catalog, with
 * the receipt fields the plan requires (tools_offered, tools_pruned_count,
 * bor_score, overlap_penalty_max, shortlist_sha256). An unknown allowlisted
 * tool is a typed denial; an empty task or malformed catalog fails closed.
 * ========================================================================= */

std::string jnum(double v) {
    if (!std::isfinite(v)) return "null";
    char buf[40];
    std::snprintf(buf, sizeof buf, "%.6g", v);
    return buf;
}

/* Deterministic tool tags: lowercase alnum segments of the tool name minus
 * the generic namespace token, so overlap measures domain redundancy rather
 * than every tool sharing "harness". */
std::vector<std::string> bor_name_tags(std::string_view name) {
    static const std::set<std::string> kGeneric = {
        "harness", "tool", "mcp", "the", "and", "for", "with", "from"};
    std::vector<std::string> tags;
    std::string cur;
    const auto flush = [&] {
        if (cur.size() >= 3 && kGeneric.count(cur) == 0) tags.push_back(cur);
        cur.clear();
    };
    for (const unsigned char c : name) {
        if (std::isalnum(c)) {
            cur.push_back(static_cast<char>(std::tolower(c)));
        } else {
            flush();
        }
    }
    flush();
    std::sort(tags.begin(), tags.end());
    tags.erase(std::unique(tags.begin(), tags.end()), tags.end());
    return tags;
}

struct BorMenuReceipt {
    std::string state = "not-requested";
    std::string task;
    std::vector<std::string> tools_offered;
    std::vector<std::string> denied;
    std::vector<std::string> denials;
    std::size_t catalog_size = 0;
    std::size_t tools_pruned_count = 0;
    std::size_t max_tools = 0;
    double      bor_score = 0.0;
    double      overlap_penalty_max = 0.0;
    std::string shortlist_sha256;
    std::string nodata;
    bool        fail_closed = false;
    std::string negative_control;
};

std::string bor_receipt_json(const BorMenuReceipt& r) {
    std::string s = "{\"state\":" + jstr(r.state) + ",\"task\":" + jstr(r.task);
    s += ",\"tools_offered\":[";
    for (std::size_t i = 0; i < r.tools_offered.size(); ++i) {
        if (i != 0) s += ",";
        s += jstr(r.tools_offered[i]);
    }
    s += "]";
    s += ",\"tools_pruned_count\":" + std::to_string(r.tools_pruned_count);
    s += ",\"catalog_size\":" + std::to_string(r.catalog_size);
    s += ",\"max_tools\":" + std::to_string(r.max_tools);
    s += ",\"bor_score\":" + jnum(r.bor_score);
    s += ",\"overlap_penalty_max\":" + jnum(r.overlap_penalty_max);
    s += ",\"shortlist_sha256\":" + jstr(r.shortlist_sha256);
    s += ",\"denied\":[";
    for (std::size_t i = 0; i < r.denied.size(); ++i) {
        if (i != 0) s += ",";
        s += jstr(r.denied[i]);
    }
    s += "],\"denials\":[";
    for (std::size_t i = 0; i < r.denials.size(); ++i) {
        if (i != 0) s += ",";
        s += jstr(r.denials[i]);
    }
    s += "]";
    s += ",\"fail_closed\":";
    s += r.fail_closed ? "true" : "false";
    if (!r.negative_control.empty()) {
        s += ",\"negative_control\":" + jstr(r.negative_control);
    }
    if (!r.nodata.empty()) s += ",\"nodata\":" + jstr(r.nodata);
    s += "}";
    return s;
}

/* REQ-43-06 / REQ-39-20: TaskToolMenu receipt attached to a task-scoped
 * `tools/list` alongside the BoR shortlist receipt. `tools_offered` and
 * `shortlist_sha256` are exactly the canonical TaskToolMenu values (sorted
 * offered ids, digest over the length-prefixed canonical list). When an
 * explicit `tool_allowlist` is supplied the TaskToolMenu is authoritative:
 * every known available allowlisted id is offered (up to the hard cap), in
 * canonical order, and unknown/unavailable/capped ids are typed denials. */
struct TaskMenuReceipt {
    std::string state = "not-requested";
    std::string task;
    std::string allowlist_source = "task-shortlist"; /* request | task-shortlist */
    std::vector<std::string> tools_offered;
    std::vector<std::string> tools_denied;
    std::vector<std::string> denials;
    uint64_t    tokens_offered = 0;
    uint64_t    tokens_monolithic = 0;
    std::size_t max_tools = 0;
    bool        bounded = false;
    bool        fail_closed = false;
    std::string shortlist_sha256;
    std::string nodata;
    /* Context-budget charge for the offered schema (REQ-43-06): the caller
     * supplies its model window and the menu is accounted before Zone C is
     * sized. Over-budget is typed, never silently truncated. */
    bool        budget_computed = false;
    uint64_t    budget_tokens = 0;
    uint64_t    budget_remaining_tokens = 0;
    std::string budget_nodata;
};

std::string task_menu_receipt_json(const TaskMenuReceipt& r) {
    std::string s = "{\"state\":" + jstr(r.state) + ",\"task\":" + jstr(r.task);
    s += ",\"allowlist_source\":" + jstr(r.allowlist_source);
    s += ",\"tools_offered\":[";
    for (std::size_t i = 0; i < r.tools_offered.size(); ++i) {
        if (i != 0) s += ",";
        s += jstr(r.tools_offered[i]);
    }
    s += "],\"tools_denied\":[";
    for (std::size_t i = 0; i < r.tools_denied.size(); ++i) {
        if (i != 0) s += ",";
        s += jstr(r.tools_denied[i]);
    }
    s += "],\"denials\":[";
    for (std::size_t i = 0; i < r.denials.size(); ++i) {
        if (i != 0) s += ",";
        s += jstr(r.denials[i]);
    }
    s += "]";
    s += ",\"tokens_offered\":" + std::to_string(r.tokens_offered);
    s += ",\"tokens_monolithic\":" + std::to_string(r.tokens_monolithic);
    s += ",\"max_tools\":" + std::to_string(r.max_tools);
    s += ",\"bounded\":";
    s += r.bounded ? "true" : "false";
    s += ",\"fail_closed\":";
    s += r.fail_closed ? "true" : "false";
    s += ",\"shortlist_sha256\":" + jstr(r.shortlist_sha256);
    s += ",\"digest_scope\":\"canonical-sorted-offered\"";
    if (!r.nodata.empty()) s += ",\"nodata\":" + jstr(r.nodata);
    if (r.budget_computed) {
        s += ",\"context_budget\":{\"budget_tokens\":" +
             std::to_string(r.budget_tokens) +
             ",\"tool_tokens\":" + std::to_string(r.tokens_offered) +
             ",\"remaining_tokens\":" + std::to_string(r.budget_remaining_tokens) +
             ",\"fits\":";
        s += r.budget_nodata.empty() ? "true" : "false";
        if (!r.budget_nodata.empty()) {
            s += ",\"nodata\":" + jstr(r.budget_nodata);
        }
        s += "}";
    }
    s += "}";
    return s;
}

/* =========================================================================
 * SERVER TRANSPORTS (Plan 23 §3, REQ-A23-01).
 *
 * stdio stays the default and its behaviour is unchanged. `uds` serves
 * newline-delimited JSON-RPC on an AF_UNIX stream socket (mode 0600, so the
 * filesystem permission is the credential). `http` serves JSON-RPC over
 * HTTP/1.1 POST on a listener, with an optional bearer credential. TLS is
 * fail-closed: a request without credentials is
 * NODATA:tls-credentials-missing, a request with credentials is
 * NODATA:tls-not-implemented - never a plaintext downgrade
 * (CW_A23_TLS_DOWNGRADE). A non-loopback bind without a bearer credential is
 * refused, so there is no unauthenticated remote authority.
 * ========================================================================= */

enum class McpTransport { Stdio, Uds, Http };

struct TransportConfig {
    McpTransport kind              = McpTransport::Stdio;
    std::string  uds_path;
    std::string  listen_host       = "127.0.0.1";
    uint16_t     listen_port       = 8765;
    bool         tls_requested     = false;
    std::string  tls_cert;
    std::string  tls_key;
    /* Client CA bundle: when set, mTLS is required (a verified client
     * certificate is the peer credential). */
    std::string  tls_ca;
    std::string  auth_token;
    int          request_timeout_ms = 120000;
    size_t       max_message_bytes  = 4u * 1024u * 1024u;
};

bool is_loopback_host(std::string_view host) {
    return host.empty() || host == "127.0.0.1" || host == "localhost" || host == "::1";
}

bool parse_host_port(const std::string& spec, std::string& host, uint16_t& port) {
    if (spec.empty()) return false;
    std::string text = spec;
    std::string port_text;
    if (text.front() == '[') {
        const size_t close = text.find(']');
        if (close == std::string::npos) return false;
        host = text.substr(1, close - 1);
        if (close + 1 < text.size()) {
            if (text[close + 1] != ':') return false;
            port_text = text.substr(close + 2);
        }
    } else {
        const size_t colon = text.rfind(':');
        if (colon == std::string::npos) {
            host = text;
        } else {
            host      = text.substr(0, colon);
            port_text = text.substr(colon + 1);
        }
    }
    if (port_text.empty()) {
        port = 0;
        return true;
    }
    char* end = nullptr;
    errno = 0;
    const unsigned long v = std::strtoul(port_text.c_str(), &end, 10);
    if (errno != 0 || end == port_text.c_str() || *end != '\0' || v > 65535ul) return false;
    port = static_cast<uint16_t>(v);
    return true;
}

/* Binds one TCP listener. `port` 0 means ephemeral; the chosen port is
 * reported through `bound_port` (used by tests and by --listen :0). */
int listen_tcp(const std::string& host, uint16_t port, uint16_t& bound_port,
               std::string& err) {
    struct addrinfo hints {};
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags    = AI_PASSIVE;
    struct addrinfo* res = nullptr;
    const std::string service = std::to_string(port);
    /* An empty host in the operator syntax (":8765") means loopback, never
     * the wildcard address: there is no unauthenticated remote bind. */
    const std::string bind_host = host.empty() ? std::string("127.0.0.1") : host;
    const int gai = ::getaddrinfo(bind_host.c_str(), service.c_str(),
                                 &hints, &res);
    if (gai != 0) {
        err = std::string("NODATA:listen-resolve-failed:") + ::gai_strerror(gai);
        return -1;
    }
    int fd = -1;
    std::string last = "NODATA:listen-bind-failed";
    for (struct addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (::bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && ::listen(fd, 16) == 0) {
            struct sockaddr_storage ss {};
            socklen_t slen = sizeof ss;
            if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&ss), &slen) == 0) {
                if (ss.ss_family == AF_INET) {
                    bound_port = ntohs(reinterpret_cast<struct sockaddr_in*>(&ss)->sin_port);
                } else if (ss.ss_family == AF_INET6) {
                    bound_port = ntohs(reinterpret_cast<struct sockaddr_in6*>(&ss)->sin6_port);
                }
            }
            last.clear();
            break;
        }
        last = std::string("NODATA:listen-bind-failed:") + std::strerror(errno);
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    if (fd < 0) err = last;
    return fd;
}

/* Binds one AF_UNIX stream listener with mode 0600. A stale socket file (no
 * live listener) is replaced; a live one or a non-socket path is refused. */
int listen_uds(const std::string& path, std::string& err) {
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    if (path.empty() || path.size() >= sizeof addr.sun_path) {
        err = "NODATA:uds-path-invalid";
        return -1;
    }
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
    struct stat st {};
    if (::lstat(path.c_str(), &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            err = "NODATA:uds-path-not-a-socket";
            return -1;
        }
        const int probe = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        bool live = false;
        if (probe >= 0) {
            live = ::connect(probe, reinterpret_cast<struct sockaddr*>(&addr),
                             sizeof addr) == 0;
            ::close(probe);
        }
        if (live) {
            err = "NODATA:uds-already-in-use";
            return -1;
        }
        (void)::unlink(path.c_str());
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        err = std::string("NODATA:uds-socket-failed:") + std::strerror(errno);
        return -1;
    }
    const mode_t old = ::umask(077);
    const int rc = ::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr);
    ::umask(old);
    if (rc != 0) {
        err = std::string("NODATA:uds-bind-failed:") + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    /* bind() honours the umask (0700 under 077); the socket is data-only, so
     * pin it to owner read/write explicitly. */
    if (::chmod(path.c_str(), 0600) != 0) {
        err = std::string("NODATA:uds-chmod-failed:") + std::strerror(errno);
        ::close(fd);
        (void)::unlink(path.c_str());
        return -1;
    }
    if (::listen(fd, 16) != 0) {
        err = std::string("NODATA:uds-listen-failed:") + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    return fd;
}

/* A stream timeout on a partial frame is refused, never parsed as if the
 * frame were complete. basic_istream swallows the exception into badbit, so
 * the transport checks the flags after the loop and answers typed. */
struct TransportTimeout {};
struct TransportTooLarge {};

class FdStreamBuf final : public std::streambuf {
public:
    FdStreamBuf(int fd, int timeout_ms, size_t max_message_bytes)
        : fd_(fd), timeout_ms_(timeout_ms), max_message_bytes_(max_message_bytes) {
        setg(buffer_.data(), buffer_.data(), buffer_.data());
        setp(nullptr, nullptr);
    }
    bool timed_out() const { return timed_out_; }
    bool too_large() const { return too_large_; }

protected:
    int_type underflow() override {
        if (gptr() < egptr()) return traits_type::to_int_type(*gptr());
        if (eof_) return traits_type::eof();
        for (;;) {
            struct pollfd pfd {};
            pfd.fd     = fd_;
            pfd.events = POLLIN;
            const int rc = ::poll(&pfd, 1, timeout_ms_ > 0 ? timeout_ms_ : -1);
            if (rc < 0) {
                if (errno == EINTR) continue;
                eof_ = true;
                return traits_type::eof();
            }
            if (rc == 0) {
                timed_out_ = true;
                if (since_newline_ > 0) throw TransportTimeout{};
                eof_ = true;
                return traits_type::eof();
            }
            const ssize_t n = ::read(fd_, buffer_.data(), buffer_.size());
            if (n < 0) {
                if (errno == EINTR) continue;
                eof_ = true;
                return traits_type::eof();
            }
            if (n == 0) {
                eof_ = true;
                return traits_type::eof();
            }
            const size_t got = static_cast<size_t>(n);
            size_t last_newline = std::string::npos;
            for (size_t i = 0; i < got; ++i) {
                if (buffer_[i] == '\n') last_newline = i;
            }
            if (last_newline == std::string::npos) {
                since_newline_ += got;
            } else {
                since_newline_ = got - last_newline - 1;
            }
            if (since_newline_ > max_message_bytes_) {
                too_large_ = true;
                throw TransportTooLarge{};
            }
            setg(buffer_.data(), buffer_.data(), buffer_.data() + got);
            return traits_type::to_int_type(*gptr());
        }
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        std::streamsize off = 0;
        while (off < n) {
            const ssize_t w = ::write(fd_, s + off, static_cast<size_t>(n - off));
            if (w <= 0) {
                if (errno == EINTR) continue;
                return off;
            }
            off += w;
        }
        return n;
    }
    int_type overflow(int_type ch) override {
        if (traits_type::eq_int_type(ch, traits_type::eof())) {
            return traits_type::not_eof(ch);
        }
        const char c = traits_type::to_char_type(ch);
        return xsputn(&c, 1) == 1 ? ch : traits_type::eof();
    }
    int sync() override { return 0; }

private:
    int    fd_;
    int    timeout_ms_;
    size_t max_message_bytes_;
    std::array<char, 8192> buffer_ {};
    size_t since_newline_ = 0;
    bool   eof_           = false;
    bool   timed_out_     = false;
    bool   too_large_     = false;
};

struct HttpRequest {
    std::string method;
    std::string target;
    std::string version;
    std::map<std::string, std::string> headers;
    std::string body;
};

/* One accepted HTTP connection: a plain fd or the same fd under a verified
 * TLS/mTLS session. All reads/writes of the HTTP layer go through here so
 * there is no code path that silently falls back to plaintext once TLS was
 * negotiated. */
struct HttpConn {
    int                       fd = -1;
    bool                      tls_active = false;
    cyber::tls::TlsConnection tls;

    bool poll_readable(int timeout_ms) {
        if (tls_active && SSL_pending(tls.raw()) > 0) return true;
        struct pollfd pfd {};
        pfd.fd     = fd;
        pfd.events = POLLIN;
        for (;;) {
            const int rc = ::poll(&pfd, 1, timeout_ms);
            if (rc < 0 && errno == EINTR) continue;
            return rc > 0;
        }
    }

    /* >0 bytes, 0 clean close, -1 failure. */
    long recv_some(void* buffer, size_t length) {
        if (tls_active) {
            cyber::tls::TlsOutcome outcome;
            return tls.read(buffer, length, outcome);
        }
        return ::recv(fd, buffer, length, 0);
    }

    bool send_all(std::string_view data) {
        if (tls_active) {
            cyber::tls::TlsOutcome outcome;
            return tls.write(data.data(), data.size(), outcome);
        }
        size_t off = 0;
        while (off < data.size()) {
            const ssize_t n =
                ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
            if (n <= 0) {
                if (errno == EINTR) continue;
                return false;
            }
            off += static_cast<size_t>(n);
        }
        return true;
    }

    void close() {
        if (tls_active) tls.shutdown();
        tls       = cyber::tls::TlsConnection{};
        tls_active = false;
        if (fd >= 0) ::close(fd);
        fd = -1;
    }
};

std::string http_header(const HttpRequest& request, std::string_view key) {
    const auto it = request.headers.find(std::string(key));
    return it == request.headers.end() ? std::string() : it->second;
}

bool constant_time_equal(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

/* Reads one bounded HTTP/1.1 request. The whole request (headers and body)
 * shares one deadline; oversized or stalled input is a typed refusal. */
bool read_http_request(HttpConn& conn, int timeout_ms, size_t max_body,
                       HttpRequest& request, std::string& err) {
    const int wait_ms = timeout_ms > 0 ? timeout_ms : 120000;
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(wait_ms);
    std::string raw;
    size_t header_end = std::string::npos;
    char chunk[8192];
    while (header_end == std::string::npos) {
        if (raw.size() > 64u * 1024u) {
            err = "NODATA:http-headers-too-large";
            return false;
        }
        const auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(
                                deadline - std::chrono::steady_clock::now()).count();
        if (remain <= 0) {
            err = "NODATA:http-header-timeout";
            return false;
        }
        if (!conn.poll_readable(static_cast<int>(remain))) {
            err = "NODATA:http-header-timeout";
            return false;
        }
        const long n = conn.recv_some(chunk, sizeof chunk);
        if (n <= 0) {
            err = "NODATA:http-header-read";
            return false;
        }
        raw.append(chunk, static_cast<size_t>(n));
        header_end = raw.find("\r\n\r\n");
        if (header_end == std::string::npos) header_end = raw.find("\n\n");
    }
    const size_t sep = raw.compare(header_end, 4, "\r\n\r\n") == 0 ? 4 : 2;
    const std::string head = raw.substr(0, header_end);
    std::string body       = raw.substr(header_end + sep);

    size_t pos = 0;
    bool first_line = true;
    while (pos <= head.size()) {
        size_t nl = head.find('\n', pos);
        if (nl == std::string::npos) nl = head.size();
        std::string line = head.substr(pos, nl - pos);
        pos = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) break;
        if (first_line) {
            first_line = false;
            const size_t sp1 = line.find(' ');
            const size_t sp2 = sp1 == std::string::npos ? std::string::npos
                                                       : line.find(' ', sp1 + 1);
            if (sp1 == std::string::npos || sp2 == std::string::npos) {
                err = "NODATA:http-malformed-request-line";
                return false;
            }
            request.method  = line.substr(0, sp1);
            request.target  = line.substr(sp1 + 1, sp2 - sp1 - 1);
            request.version = line.substr(sp2 + 1);
            continue;
        }
        const size_t colon = line.find(':');
        if (colon == std::string::npos) {
            err = "NODATA:http-malformed-header";
            return false;
        }
        std::string key = line.substr(0, colon);
        std::string value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
            value.erase(value.begin());
        }
        while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
            value.pop_back();
        }
        for (char& c : key) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        request.headers[key] = value;
    }
    if (request.method.empty()) {
        err = "NODATA:http-malformed-request-line";
        return false;
    }
    if (request.headers.count("transfer-encoding") != 0) {
        err = "NODATA:http-chunked-not-supported";
        return false;
    }
    uint64_t content_length = 0;
    const auto cl = request.headers.find("content-length");
    if (cl != request.headers.end()) {
        char* end = nullptr;
        errno = 0;
        const unsigned long long v = std::strtoull(cl->second.c_str(), &end, 10);
        if (errno != 0 || end == cl->second.c_str() || *end != '\0') {
            err = "NODATA:http-content-length-invalid";
            return false;
        }
        content_length = static_cast<uint64_t>(v);
    }
    if (request.method == "POST") {
        if (cl == request.headers.end()) {
            err = "NODATA:http-content-length-required";
            return false;
        }
        if (content_length > max_body) {
            err = "NODATA:http-body-too-large";
            return false;
        }
        while (body.size() < content_length) {
            const auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    deadline - std::chrono::steady_clock::now()).count();
            if (remain <= 0) {
                err = "NODATA:http-body-timeout";
                return false;
            }
            if (!conn.poll_readable(static_cast<int>(remain))) {
                err = "NODATA:http-body-timeout";
                return false;
            }
            const long n = conn.recv_some(chunk, sizeof chunk);
            if (n <= 0) {
                err = "NODATA:http-body-read";
                return false;
            }
            body.append(chunk, static_cast<size_t>(n));
        }
        body.resize(static_cast<size_t>(content_length));
    }
    request.body = std::move(body);
    return true;
}

void http_respond(HttpConn& conn, int status, std::string_view reason, const std::string& body,
                  const std::string& extra_headers = {},
                  std::string_view content_type = "application/json") {
    std::string head = "HTTP/1.1 " + std::to_string(status) + " " + std::string(reason) + "\r\n";
    head += "Content-Type: " + std::string(content_type) + "\r\n";
    head += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    head += "Connection: close\r\n";
    head += extra_headers;
    head += "\r\n";
    head += body;
    (void)conn.send_all(head);
}

} // namespace

#ifndef CYBER_MCP_NO_MAIN
namespace {

/* Static usage text. --help/-h and --self-check are answered before any server
 * transport, catalog or ledger side effect in main(). */
void print_usage(std::ostream& out) {
    out <<
        "cyber-mcp 2.0.0 - native JSON-RPC 2.0 MCP server\n"
        "\n"
        "Usage: cyber-mcp [options]\n"
        "\n"
        "Options:\n"
        "  --repo DIR                 workspace root (default .)\n"
        "  --ring FILE, --shm FILE    read-only telemetry ring (default build/cyberd_ring.shm)\n"
        "  --db FILE, --daemon-db FILE read-only control ledger\n"
        "  --fleet-db FILE            durable fleet store\n"
        "  --transport stdio|uds|http transport (default stdio)\n"
        "  --listen HOST:PORT         HTTP listen address\n"
        "  --uds-path FILE            UDS socket path\n"
        "  --auth-token TOKEN         bearer credential for HTTP/UDS\n"
        "  --tls --tls-cert FILE --tls-key FILE [--tls-ca FILE]\n"
        "                             TLS 1.2+ with real certificate verification;\n"
        "                             --tls-ca also requires a client certificate (mTLS)\n"
        "  --authority ID             server authority id\n"
        "  --require-authority-proof  refuse role declarations without a signed proof\n"
        "  --self-check [--json]      report capability admissibility and exit\n"
        "  --help, -h                 print this usage, then exit\n";
}

/* Plan 24 REQ-A24-04: shipped-surface self-check from the same honest
 * capability registry + probes as `cyber self-check`. A surface that cannot be
 * probed in this process stays typed NODATA, never a fabricated pass. */
bool self_check_entry_point_live(const std::string& entry_point) {
    if (entry_point.empty()) return false;
    std::error_code ec;
    const std::filesystem::path self =
        std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec && self.filename() == entry_point) return true;
    const std::filesystem::path candidate =
        (ec || self.empty() ? std::filesystem::path(".") : self.parent_path()) / entry_point;
    if (!std::filesystem::is_regular_file(candidate, ec)) return false;
    const auto perms = std::filesystem::status(candidate, ec).permissions();
    return (perms & std::filesystem::perms::owner_exec) != std::filesystem::perms::none;
}

std::vector<std::string> self_check_nodata_ids(const std::string& json) {
    std::vector<std::string> ids;
    const size_t caps = json.find("\"capabilities\":[");
    if (caps == std::string::npos) return ids;
    const size_t caps_end = json.find("],\"exit_code\"", caps);
    size_t pos = caps;
    while (true) {
        const size_t id_pos = json.find("\"id\":\"", pos);
        if (id_pos == std::string::npos ||
            (caps_end != std::string::npos && id_pos > caps_end)) {
            break;
        }
        const size_t id_start = id_pos + 6;
        const size_t id_end   = json.find('"', id_start);
        if (id_end == std::string::npos) break;
        const std::string id = json.substr(id_start, id_end - id_start);
        const size_t state_pos = json.find("\"state\":\"", id_end);
        if (state_pos == std::string::npos ||
            (caps_end != std::string::npos && state_pos > caps_end)) {
            break;
        }
        const size_t state_start = state_pos + 9;
        const size_t state_end   = json.find('"', state_start);
        if (state_end == std::string::npos) break;
        if (json.compare(state_start, state_end - state_start, "NoData") == 0) {
            ids.push_back(id);
        }
        pos = state_end;
    }
    return ids;
}

int run_self_check_surface(bool json) {
    (void)cyber::capability::run_frontier_canaries(false);
    const auto registry = cyber::capability::build_default_registry();
    cyber::capability::SelfCheckProbes probes;
    probes.entry_point_live = self_check_entry_point_live;
    const auto report = cyber::capability::run_self_check(registry, probes);

    if (json) {
        std::cout << report.json << "\n";
    } else {
        std::cout << "self_check surface=cyber-mcp ok=" << (report.ok ? "true" : "false")
                  << " total=" << report.total
                  << " admissible=" << report.admissible
                  << " nodata=" << report.nodata
                  << " registry_sha256=" << registry.sha256_hex() << "\n";
        for (const auto& id : self_check_nodata_ids(report.json)) {
            std::string reason;
            for (const auto& cap : registry.all()) {
                if (cap.id == id) {
                    reason = cap.nodata_reason;
                    break;
                }
            }
            std::cout << "NODATA " << id << " " << reason << "\n";
        }
        const auto& tools = cyber::capability::mcp_tool_status();
        size_t implemented = 0;
        for (const auto& tool : tools) {
            if (tool.implemented) ++implemented;
        }
        std::cout << "mcp_tools advertised=" << tools.size()
                  << " implemented=" << implemented
                  << " nodata=" << (tools.size() - implemented) << "\n";
        for (const auto& failure : report.failures) {
            std::cout << "FAILURE " << failure << "\n";
        }
    }
    return report.ok ? 0 : 2;
}

} // namespace

int main(int argc, char** argv) {
    /* --help/-h and --self-check are answered before any side effect: no
     * transport listener, catalog load, ledger attach or MCP session. */
    bool self_check_requested = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(std::cout);
            return 0;
        }
        if (arg == "--self-check") self_check_requested = true;
    }
    if (self_check_requested) {
        bool json = false;
        for (int i = 1; i < argc; ++i) {
            if (std::string(argv[i]) == "--json") json = true;
        }
        return run_self_check_surface(json);
    }

    /* A client that disconnects mid-response closes stdout under us. Ignoring
     * SIGPIPE turns that into an EPIPE on the stream, so the server exits
     * cleanly instead of dying on a signal. */
    ::signal(SIGPIPE, SIG_IGN);
    std::string repo_root = ".";
    bool repo_explicit = false;
    std::string ring_override;
    std::string daemon_db_override;
    std::string fleet_db_override;
    std::string transport_arg;
    std::string listen_arg;
    std::string uds_path_arg;
    std::string auth_token_arg;
    std::string tls_cert_arg;
    std::string tls_key_arg;
    std::string tls_ca_arg;
    std::string authority_arg;
    bool require_authority_proof_arg = false;
    int request_timeout_arg = -1;
    long long max_message_arg = -1;
    bool tls_flag = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--repo" && i + 1 < argc) {
            repo_root = argv[++i];
            repo_explicit = true;
        } else if ((a == "--ring" || a == "--shm") && i + 1 < argc) {
            /* --shm is the operator-facing alias for the SPSC telemetry ring. */
            ring_override = argv[++i];
        } else if ((a == "--daemon-db" || a == "--db" || a == "--control-db") &&
                   i + 1 < argc) {
            /* --db/--control-db select the read-only daemon observation ledger. */
            daemon_db_override = argv[++i];
        } else if (a == "--fleet-db" && i + 1 < argc) {
            /* Durable fleet store, the same default cyberd uses. */
            fleet_db_override = argv[++i];
        } else if (a == "--transport" && i + 1 < argc) {
            transport_arg = argv[++i];
        } else if (a == "--listen" && i + 1 < argc) {
            listen_arg = argv[++i];
        } else if (a == "--uds-path" && i + 1 < argc) {
            uds_path_arg = argv[++i];
        } else if (a == "--auth-token" && i + 1 < argc) {
            auth_token_arg = argv[++i];
        } else if (a == "--tls") {
            tls_flag = true;
        } else if (a == "--tls-cert" && i + 1 < argc) {
            tls_cert_arg = argv[++i];
        } else if (a == "--tls-key" && i + 1 < argc) {
            tls_key_arg = argv[++i];
        } else if (a == "--tls-ca" && i + 1 < argc) {
            tls_ca_arg = argv[++i];
        } else if (a == "--request-timeout-ms" && i + 1 < argc) {
            request_timeout_arg = std::atoi(argv[++i]);
        } else if (a == "--max-message-bytes" && i + 1 < argc) {
            max_message_arg = std::atoll(argv[++i]);
        } else if (a == "--authority" && i + 1 < argc) {
            authority_arg = argv[++i];
        } else if (a == "--require-authority-proof") {
            require_authority_proof_arg = true;
        }
    }
    /* Observation sources default to the daemon artifacts under the repo root.
     * --ring/--daemon-db (or the matching env vars) let an operator or a test
     * point the read-only bridge at a fixture without touching the defaults. */
    const auto env_or = [](const char* name, std::string fallback) {
        const char* v = std::getenv(name);
        return (v != nullptr && v[0] != '\0') ? std::string(v) : std::move(fallback);
    };

    /* Transport selection (Plan 23 §3). Flags win over the environment; the
     * default stays stdio so existing clients are unchanged. */
    TransportConfig transport;
    {
        const std::string kind =
            !transport_arg.empty()
                ? transport_arg
                : env_or("CYBER_MCP_TRANSPORT", std::string("stdio"));
        if (kind == "stdio") {
            transport.kind = McpTransport::Stdio;
        } else if (kind == "uds") {
            transport.kind = McpTransport::Uds;
        } else if (kind == "http") {
            transport.kind = McpTransport::Http;
        } else {
            std::fprintf(stderr, "cyber-mcp: NODATA:transport-unknown:%s\n", kind.c_str());
            return 2;
        }
        transport.uds_path = !uds_path_arg.empty()
                                 ? uds_path_arg
                                 : env_or("CYBER_MCP_UDS_PATH", std::string());
        transport.auth_token = !auth_token_arg.empty()
                                   ? auth_token_arg
                                   : env_or("CYBER_MCP_AUTH_TOKEN", std::string());
        transport.tls_cert = !tls_cert_arg.empty() ? tls_cert_arg
                                                   : env_or("CYBER_MCP_TLS_CERT", std::string());
        transport.tls_key = !tls_key_arg.empty() ? tls_key_arg
                                                 : env_or("CYBER_MCP_TLS_KEY", std::string());
        transport.tls_ca = !tls_ca_arg.empty() ? tls_ca_arg
                                               : env_or("CYBER_MCP_TLS_CA", std::string());
        const char* tls_env = std::getenv("CYBER_MCP_TLS");
        transport.tls_requested =
            tls_flag || (tls_env != nullptr && std::string(tls_env) != "0");
        const std::string listen_spec =
            !listen_arg.empty() ? listen_arg : env_or("CYBER_MCP_LISTEN", std::string());
        if (!listen_spec.empty() &&
            !parse_host_port(listen_spec, transport.listen_host, transport.listen_port)) {
            std::fprintf(stderr, "cyber-mcp: NODATA:listen-invalid:%s\n",
                         listen_spec.c_str());
            return 2;
        }
        if (request_timeout_arg >= 0) {
            transport.request_timeout_ms = request_timeout_arg;
        } else if (const char* v = std::getenv("CYBER_MCP_REQUEST_TIMEOUT_MS");
                   v != nullptr && v[0] != '\0') {
            transport.request_timeout_ms = std::atoi(v);
        }
        if (max_message_arg > 0) {
            transport.max_message_bytes = static_cast<size_t>(max_message_arg);
        } else if (const char* v = std::getenv("CYBER_MCP_MAX_MESSAGE_BYTES");
                   v != nullptr && v[0] != '\0') {
            const long long parsed = std::atoll(v);
            if (parsed > 0) transport.max_message_bytes = static_cast<size_t>(parsed);
        }
        /* Fail closed, never downgrade: TLS only exists on the TCP HTTP
         * transport, and missing/unreadable material is refused here with the
         * specific reason. The real context (chain, key match, trust store) is
         * built before the listener binds, so no failure path opens a
         * plaintext listener (CW_A23_TLS_DOWNGRADE). */
        if (transport.tls_requested && transport.kind != McpTransport::Http) {
            std::fprintf(stderr, "cyber-mcp: NODATA:tls-unsupported-transport (no plaintext "
                                 "fallback)\n");
            return 2;
        }
        if (transport.tls_requested) {
            const std::string state =
                cyber::mcp_transport::tls_material_state(transport.tls_cert, transport.tls_key);
            if (!state.empty()) {
                std::fprintf(stderr, "cyber-mcp: NODATA:%s (no plaintext fallback)\n",
                             state.c_str());
                return 2;
            }
        }
        if (!transport.auth_token.empty() &&
            !cyber::mcp_transport::auth_token_syntactically_valid(transport.auth_token)) {
            std::fprintf(stderr, "cyber-mcp: NODATA:auth-token-invalid\n");
            return 2;
        }
        const bool mtls_peer_credential =
            transport.tls_requested && !transport.tls_ca.empty();
        if (transport.kind == McpTransport::Http &&
            !is_loopback_host(transport.listen_host) &&
            transport.auth_token.empty() && !mtls_peer_credential) {
            std::fprintf(stderr,
                         "cyber-mcp: NODATA:unauthenticated-non-loopback-bind:%s\n",
                         transport.listen_host.c_str());
            return 2;
        }
        if (transport.kind == McpTransport::Http &&
            !is_loopback_host(transport.listen_host) &&
            !transport.auth_token.empty() &&
            transport.auth_token.size() < 16) {
            std::fprintf(stderr, "cyber-mcp: NODATA:auth-token-too-weak "
                                 "(non-loopback bind needs >= 16 bytes)\n");
            return 2;
        }
        if (transport.kind == McpTransport::Uds && transport.uds_path.empty()) {
            std::fprintf(stderr, "cyber-mcp: NODATA:uds-path-required\n");
            return 2;
        }
    }
    /* Authority id of this server (Plan 23 §2/§5). Empty means no authority
     * enforcement: the process is a plain local tool server. */
    const std::string authority_id =
        !authority_arg.empty() ? authority_arg
                               : env_or("CYBER_MCP_AUTHORITY", std::string());
    /* Signed authority proofs: always verified when presented; required for
     * authority/subordinate declarations when this flag is on. */
    bool require_authority_proof = require_authority_proof_arg;
    if (!require_authority_proof) {
        const std::string env = env_or("CYBER_MCP_REQUIRE_AUTHORITY_PROOF", std::string());
        require_authority_proof = env == "1" || env == "true";
    }
    /* Federation role/lease registry (Plan 23 §2/§5, INV-A23-1). One per
     * server process: a second session claiming the same authority, a
     * subordinate trying to promote itself, or a replayed lease epoch is
     * refused typed before any tool handler runs. */
    cyber::mcp_federation::FederationRegistry federation(authority_id);
    /* The signed mutation ledger (single authority) is separate from the
     * daemon observation ledger. Reads never open the former. */
    const std::string control_db_path = repo_root + "/.cyber/control.db";
    const std::string daemon_db_path = env_or(
        "CYBER_MCP_DAEMON_DB",
        daemon_db_override.empty() ? repo_root + "/build/cyberd_control.db"
                                   : daemon_db_override);
    const std::string ring_path = env_or(
        "CYBER_MCP_RING_PATH",
        ring_override.empty() ? repo_root + "/build/cyberd_ring.shm" : ring_override);
    const std::string fleet_db_path = env_or(
        "CYBER_MCP_FLEET_DB",
        fleet_db_override.empty() ? repo_root + "/build/cyberd_fleet.db" : fleet_db_override);

    /* The v3 catalog is a harness asset resolved from the harness root, not
     * from the cwd, so the advertised tool surface is identical wherever the
     * server was started. A missing catalog is a typed NODATA, never a silent
     * reduction to the canonical table alone. */
    const CatalogLocation catalog_location =
        resolve_catalog_location(repo_root, repo_explicit);
    const CatalogEntries catalog = load_plan31_tool_catalog(catalog_location.path);
    /* A location that is already typed NODATA is the precise reason (absent at
     * an explicit repo, at $CYBER_HARNESS_ROOT, or nowhere); a parse failure at
     * an OK location is reported as its own NODATA:catalog-malformed reason. */
    const std::string catalog_state =
        catalog.error.empty()
            ? catalog_location.state
            : (catalog_location.state.rfind("NODATA:", 0) == 0
                   ? catalog_location.state
                   : "NODATA:" + catalog.error);
    /* The v3 catalog feeds the canonical registry: every catalog entry becomes
     * a classified tool in this process, carrying its catalog inputSchema, so
     * dispatch_tool and self-check treat it exactly like a canonical tool.
     * tools/list deduplicates it against the compiled-in set afterwards. A
     * catalog entry with no route is registered as typed NODATA, never as a
     * silent success. */
    for (const std::string& entry : catalog.tools) {
        const std::string cname = extract_json_string(entry, "name");
        if (cname.empty() || is_advertised_tool(cname)) continue;
        const std::string cdesc  = extract_json_string(entry, "description");
        const std::string cschema = extract_json_object_field(entry, "inputSchema");
        const bool routable = route_for(cname) != ToolRoute::NoData;
        cyber::capability::register_mcp_tool(
            cname, cdesc, routable,
            routable ? std::string{} : std::string("no-dispatch-route"), cschema);
    }
    /* Plan 32-38 MCP introspection tools are declared canonically in
     * config/mcp_tools.v3.json and loaded by the catalog loop above. */

    /* A catalog entry is a declaration even when the capability table does not
     * know it: an unrouted catalog tool is advertised as NODATA, so its call
     * must answer NODATA rather than "Tool not found". */
    auto catalog_declares = [&catalog](const std::string& name) {
        for (const std::string& entry : catalog.tools) {
            if (extract_json_string(entry, "name") == name) return true;
        }
        return false;
    };

    /* TOL-08: one private state root per client. The env override exists so a
     * federation deployment (or a test) can place client state on its own
     * volume; the default stays inside the repo's .cyber directory. */
    const char* env_client_root = std::getenv("CYBER_MCP_CLIENT_ROOT");
    const std::string client_root =
        (env_client_root != nullptr && env_client_root[0] != '\0')
            ? std::string(env_client_root)
            : repo_root + "/.cyber/mcp_clients";

    std::map<std::string, std::shared_ptr<ClientScope>> clients;
    std::string current_client = "stdio";
    /* Verified TLS peer certificate fingerprint for the connection being
     * served; empty on stdio/UDS. A peer-bound authority proof must match it. */
    std::string current_peer_identity;
    auto client_for = [&](const std::string& raw) -> std::shared_ptr<ClientScope> {
        const std::string id = sanitize_client_id(raw);
        auto it = clients.find(id);
        if (it != clients.end()) return it->second;
        auto scope = make_client_scope(client_root, id);
        clients.emplace(id, scope);
        return scope;
    };

    /* Per-session receipt chain (Plan 23 REQ-A23-19/21). The hns id is the
     * connection's session id, never a per-call mint; the journal lives in the
     * client's private state root so a restart resumes the same chain. */
    McpReceiptChain session_receipts;
    auto record_receipt = [&](const ClientScope& scope, std::string_view tool,
                              const std::string& args_json, const std::string& result_json,
                              std::string_view verdict, int error_code,
                              std::string_view denial_reason,
                              const std::string& abi_receipt = {}) {
        return session_receipts.append(scope.session_id, scope.id, tool, args_json,
                                       result_json, verdict, error_code, denial_reason,
                                       abi_receipt, scope.state_root + "/receipts.v3.jsonl");
    };

    /* The signed control ledger is opened lazily and only for a signed
     * mutation: read-only MCP sessions never create or open it read-write. */
    std::unique_ptr<cyber::storage::AsyncWalWriter> control_wal;
    auto ensure_control_wal = [&]() -> cyber::storage::AsyncWalWriter* {
        if (!control_wal) {
            try {
                control_wal = std::make_unique<cyber::storage::AsyncWalWriter>(control_db_path, true);
            } catch (const std::exception&) {
                return nullptr;
            }
        }
        return control_wal.get();
    };

    /* Observation sources are attached read-only (mode=ro / O_RDONLY). An
     * absent file stays a typed NODATA; nothing is created as a side effect. */
    ReadOnlyLedger daemon_ledger(daemon_db_path);
    ReadOnlyRing   ring;
    {
        std::string ring_err;
        ring.attach(ring_path, ring_err);
    }

    /* Live inotify-backed KG daemon so MCP queries never return stale repo state.
     * Startup is lazy: the daemon watches the tree but does not scan it until a
     * query needs the graph (see ensure_lattice_indexed). A caller that set the
     * switch explicitly keeps its choice; otherwise MCP opts in.
     * A refused start (typed NODATA, e.g. the replay memory bound) is
     * reported and the KG-backed tools answer no-live-kg; the MCP server
     * itself still serves the rest of the tool surface. */
    if (std::getenv("CYBER_LATTICE_LAZY_START") == nullptr) {
        ::setenv("CYBER_LATTICE_LAZY_START", "1", 1);
    }
    cyber::kg::SemanticLatticeDaemon lattice(repo_root, "mcp_live");
    LatticeIndexState lattice_index;
    bool lattice_started         = false;
    bool lattice_start_attempted = false;
    /* Starting the lattice is bounded work (journal replay is memory-guarded,
     * the scan is lazy) but it is still repository work: it happens on the
     * first tools/call, never before initialize/tools/list are answered. A
     * refusal stays a typed NODATA reason and the rest of the surface keeps
     * serving. */
    auto ensure_lattice_started = [&]() -> bool {
        if (lattice_start_attempted) return lattice_started;
        lattice_start_attempted = true;
        lattice_started         = lattice.start();
        if (!lattice_started) {
            std::fprintf(stderr,
                         "cyber-mcp: NODATA:live-kg-unavailable (see cyber-lattice message above)\n");
        } else {
            cyber::kg::LiveKgRegistry::global().register_daemon("mcp_live", &lattice, true);
        }
        return lattice_started;
    };

    /* Grounded chat sources (Plan 30 REQ-30-25/26). The deterministic harness
     * owns MAG retrieval and grounding; the model is a bounded leaf
     * synthesizer reached through the provider transport built from the same
     * declarative table cyberd uses. With no provider table, no selectable
     * provider, or no key, the turn stays a typed NODATA - never a canned
     * answer and never a fabricated citation. */
    /* The live limit table for the selected chat provider/model. The operator
     * query tools derive their token ceiling from this row instead of a
     * hardcoded cap. Declared in main's scope so every tools/call context
     * carries it.
     *
     * Loading config/providers.toml is deferred to the first tools/call:
     * `initialize` and `tools/list` must answer even when the provider table is
     * huge, malformed or unreadable, so startup never blocks on it. A refused
     * or absent table stays typed absence (no provider, no limits row) - it is
     * not a fatal condition and never a silent default. */
    auto provider_limits = std::make_shared<cyber::ctxm::LimitRegistry>();
    std::string provider_name;
    std::string provider_model;
    bool        providers_loaded = false;
    auto ensure_provider_registry = [&]() {
        if (providers_loaded) return;
        providers_loaded = true;
        auto registry = std::make_shared<cyber::fleet::ProviderRegistry>();
        cyber::fleet::ProviderSpec spec;
        std::string model;
        std::string registry_err;
        const std::string providers_path =
            (std::filesystem::path(repo_root) / "config" / "providers.toml").string();
        if (registry->load(providers_path, &registry_err, provider_limits.get())) {
            /* Optional operator override: without it the registry's own
             * priority order decides. select() still falls back when the
             * requested provider is unavailable. */
            const char* requested_env = std::getenv("CYBER_MCP_CHAT_PROVIDER");
            const std::string requested = (requested_env != nullptr) ? requested_env : "";
            if (const cyber::fleet::ProviderSpec* selected = registry->select(requested)) {
                spec = *selected;
                /* No discovery ran here, so no pricing is known. When the
                 * registry asks for free models, prefer an explicitly
                 * free/contributor id over an arbitrary first entry. */
                if (spec.free_only) {
                    for (const std::string& id : spec.model_ids) {
                        if (id.find("contributor") != std::string::npos ||
                            id.find("free") != std::string::npos) {
                            model = id;
                            break;
                        }
                    }
                }
                if (model.empty() && !spec.model_ids.empty()) model = spec.model_ids.front();
            }
        }
        provider_name  = spec.name;
        provider_model = model;
        cyber::control::UnknownTurnSources sources;
        if (!spec.name.empty()) {
            sources.provider = [registry, spec, model](std::string_view prompt) -> std::string {
                cyber::fleet::LlmCall call;
                call.spec           = spec;
                call.model          = model;
                call.task_class     = "chat";
                call.context_tokens = (prompt.size() + 3) / 4;
                call.messages.push_back(
                    cyber::fleet::SubqMessage{"user", std::string(prompt)});
                const cyber::fleet::LlmReply reply = cyber::fleet::call_provider(call);
                return reply.ok ? reply.content : reply.reason;
            };
        }
        sources.mag_json_path =
            (std::filesystem::path(repo_root) / ".cyber" / "mag.json").string();
        cyber::control::bind_unknown_turn_sources(std::move(sources));
    };

    cyber::upgrade::ChatEventProjector projector;
    projector.register_task("TASK-BOOT", "SEALED", cyber::core::sha256_hex("TASK-BOOT"));

    /* Request ids cancelled by `notifications/cancelled` or `$/cancelRequest`:
     * a later request carrying a cancelled id is refused typed and receipted
     * instead of executing. Bounded so a hostile client cannot grow it. */
    std::set<std::string> cancelled_request_ids;

    /* One JSON-RPC message stream. stdio passes cin/cout unchanged; the socket
     * transports pass an fd-backed stream or the in-memory body of one HTTP
     * POST. Parsing, dispatch, receipts and denials are identical everywhere. */
    auto run_stream = [&](std::istream& in, std::ostream& out) {
    auto write_rpc_error = [&](const std::string& id_token, int code,
                               const std::string& message, const std::string& receipt = {}) {
        out << "{\"jsonrpc\":\"2.0\",\"id\":" << id_token << ",\"error\":{\"code\":"
            << code << ",\"message\":" << jstr(message);
        if (!receipt.empty()) out << ",\"data\":{\"receipt\":" << receipt << "}";
        out << "}}\n" << std::flush;
    };
    auto params_json_of = [](const cyber::json::Value* params) {
        std::string s = "{}";
        if (params != nullptr) (void)cyber::json::serialize(*params, &s);
        return s;
    };
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        /* One strict parse per message. Nothing downstream searches the raw
         * line for a field again. */
        const cyber::json::ParseResult parsed = cyber::json::parse(line, 64);
        std::string id = "null";
        if (!parsed.ok) {
            write_rpc_error("null", -32700,
                            std::string("Parse error: ") +
                                cyber::json::parse_error_name(parsed.error) + " at offset " +
                                std::to_string(parsed.offset));
            continue;
        }
        const cyber::json::Value& request = parsed.value;
        if (request.kind != cyber::json::Value::Kind::Object) {
            /* MCP 2025-11-25 removed JSON-RPC batching; a batch is rejected as
             * a whole rather than half-applied. */
            write_rpc_error("null", -32600,
                            request.kind == cyber::json::Value::Kind::Array
                                ? "Invalid request: JSON-RPC batch is not supported by MCP 2025-11-25"
                                : "Invalid request: JSON-RPC message must be an object");
            continue;
        }
        const RpcIdState id_state = rpc_id_token(request, id);
        if (id_state == RpcIdState::Invalid) {
            write_rpc_error("null", -32600,
                            "Invalid request: id must be a string, number or null");
            continue;
        }
        std::string version;
        if (!cyber::json::read_string(request, "jsonrpc", &version) || version != "2.0") {
            write_rpc_error(id, -32600, "Invalid request: jsonrpc must be \"2.0\"");
            continue;
        }
        std::string method;
        if (!cyber::json::read_string(request, "method", &method) || method.empty()) {
            write_rpc_error(id, -32600,
                            "Invalid request: method must be a non-empty string");
            continue;
        }
        const cyber::json::Value* params = nullptr;
        if (!rpc_params(request, params)) {
            write_rpc_error(id, -32600,
                            "Invalid request: params must be an object or array");
            continue;
        }
        /* Cancellation is a notification: no JSON-RPC response, but it is
         * receipted and the cancelled id is tombstoned so a later request that
         * reuses it is refused instead of executed (REQ-A23-11,
         * CW_A23_CANCEL_LEAK). */
        if (method == "notifications/cancelled" || method == "$/cancelRequest") {
            std::string cancelled_id;
            if (const cyber::json::Value* rid = rpc_member(request, params, "requestId")) {
                (void)cyber::json::serialize(*rid, &cancelled_id);
            }
            const auto scope = client_for(current_client);
            (void)record_receipt(*scope, method, params_json_of(params), {}, "CANCELLED",
                                 -32800, "request-cancelled");
            if (!cancelled_id.empty()) {
                if (cancelled_request_ids.size() >= 1024) {
                    cancelled_request_ids.erase(cancelled_request_ids.begin());
                }
                cancelled_request_ids.insert(cancelled_id);
            }
            continue;
        }
        if (id_state == RpcIdState::Absent) {
            /* Notification: JSON-RPC forbids a response, even for an unknown
             * method or a dispatch failure. */
            continue;
        }
        if (cancelled_request_ids.erase(id) != 0) {
            const auto scope = client_for(current_client);
            /* Name the tool and hash its arguments like a tools/call receipt;
             * fall back to the method for a non-tools request. */
            std::string cancelled_tool = method;
            std::string cancelled_args = params_json_of(params);
            if (params != nullptr && params->kind == cyber::json::Value::Kind::Object) {
                if (const cyber::json::Value* name = params->find("name");
                    name != nullptr && name->kind == cyber::json::Value::Kind::String) {
                    cancelled_tool = name->text;
                }
                if (const cyber::json::Value* arguments = params->find("arguments");
                    arguments != nullptr &&
                    arguments->kind == cyber::json::Value::Kind::Object) {
                    (void)cyber::json::serialize(*arguments, &cancelled_args);
                }
            }
            const std::string receipt = record_receipt(
                *scope, cancelled_tool, cancelled_args, {}, "DENIED", -32800,
                "request-cancelled");
            write_rpc_error(id, -32800, "Request cancelled", receipt);
            continue;
        }

        try {
        if (method == "initialize") {
            if (params != nullptr && params->kind != cyber::json::Value::Kind::Object) {
                write_rpc_error(id, -32602,
                                "Invalid params: initialize params must be an object");
                continue;
            }
            const cyber::json::Value* client_info = rpc_member(request, params, "clientInfo");
            std::string announced;
            if (client_info != nullptr) {
                (void)cyber::json::read_string(*client_info, "name", &announced);
            }
            if (!announced.empty()) current_client = announced;
            const auto scope = client_for(current_client);
            const std::string params_json = params_json_of(params);

            /* Authority declaration (Plan 23 §2/§5): a second authority token
             * for an authority-owned session is refused typed and receipted,
             * never silently accepted (CW_A23_SECOND_AUTHORITY). */
            std::string declared_authority;
            std::string declared_role_text;
            bool        role_malformed = false;
            cyber::mcp_federation::AuthorityProof authority_proof;
            bool        proof_present = false;
            bool        proof_malformed = false;
            if (const cyber::json::Value* pmeta = rpc_member(request, params, "_meta");
                pmeta != nullptr && pmeta->kind == cyber::json::Value::Kind::Object) {
                (void)cyber::json::read_string(*pmeta, "authority", &declared_authority);
                if (const cyber::json::Value* rv = pmeta->find("role")) {
                    if (rv->kind == cyber::json::Value::Kind::String) {
                        declared_role_text = rv->text;
                    } else {
                        role_malformed = true;
                    }
                }
                if (const cyber::json::Value* pv = pmeta->find("authority_proof");
                    pv != nullptr) {
                    proof_present   = true;
                    proof_malformed = !parse_authority_proof(*pv, authority_proof);
                }
            }
            if (!authority_id.empty() && !declared_authority.empty() &&
                declared_authority != authority_id) {
                const std::string receipt = record_receipt(
                    *scope, "initialize", params_json, {}, "DENIED", -32002,
                    "authority-mismatch");
                write_rpc_error(id, -32002,
                                "Unauthorized: authority mismatch (second authority refused)",
                                receipt);
                continue;
            }
            /* Federation role registry (Plan 23 §2, INV-A23-1). A legacy
             * client that names the authority without a role is the authority
             * by declaration; an explicit role is honoured. Exactly one live
             * authority per authority id is admitted; a subordinate can never
             * promote itself. */
            bool role_ok = true;
            cyber::mcp_federation::Role declared_role =
                cyber::mcp_federation::Role::None;
            if (!declared_role_text.empty()) {
                declared_role =
                    cyber::mcp_federation::parse_role(declared_role_text, &role_ok);
            } else if (!declared_authority.empty()) {
                declared_role = cyber::mcp_federation::Role::Authority;
            }
            if (role_malformed || !role_ok) {
                const std::string receipt = record_receipt(
                    *scope, "initialize", params_json, {}, "DENIED", -32002,
                    "federation-role-invalid");
                write_rpc_error(id, -32002,
                                "Unauthorized: invalid federation role", receipt);
                continue;
            }
            cyber::mcp_federation::Declaration declaration;
            if (proof_present && proof_malformed) {
                const std::string receipt = record_receipt(
                    *scope, "initialize", params_json, {}, "DENIED", -32002,
                    "authority-proof-malformed");
                write_rpc_error(id, -32002,
                                "Unauthorized: malformed authority proof", receipt);
                continue;
            }
            if (proof_present) {
                /* The signed statement must agree with the plaintext
                 * declaration if one was also sent: no field may be swapped
                 * between the two representations. */
                if ((!declared_authority.empty() &&
                     declared_authority != authority_proof.authority) ||
                    (!declared_role_text.empty() &&
                     declared_role != authority_proof.role)) {
                    const std::string receipt = record_receipt(
                        *scope, "initialize", params_json, {}, "DENIED", -32002,
                        "authority-proof-declaration-mismatch");
                    write_rpc_error(id, -32002,
                                    "Unauthorized: authority proof does not match declaration",
                                    receipt);
                    continue;
                }
                const auto proven = federation.declare_proven(
                    scope->session_id, authority_proof,
                    cyber::mcp_federation::wall_now_ns(), current_peer_identity,
                    /*require_peer_binding=*/!current_peer_identity.empty());
                if (!proven.ok()) {
                    const std::string reason = proven.proof != cyber::mcp_federation::ProofCode::Ok
                        ? denial_reason_token(cyber::mcp_federation::proof_token(proven.proof))
                        : denial_reason_token(cyber::mcp_federation::declaration_token(
                              proven.declaration.code));
                    const std::string receipt = record_receipt(
                        *scope, "initialize", params_json, {}, "DENIED", -32002, reason);
                    write_rpc_error(id, -32002,
                                    "Unauthorized: federation authority proof refused",
                                    receipt);
                    continue;
                }
                declared_role      = authority_proof.role;
                declared_authority = authority_proof.authority;
                declaration        = proven.declaration;
            } else {
                if (require_authority_proof &&
                    declared_role != cyber::mcp_federation::Role::None) {
                    const std::string receipt = record_receipt(
                        *scope, "initialize", params_json, {}, "DENIED", -32002,
                        "authority-proof-required");
                    write_rpc_error(id, -32002,
                                    "Unauthorized: signed authority proof required",
                                    receipt);
                    continue;
                }
                declaration =
                    federation.declare(scope->session_id, declared_role, declared_authority);
            }
            if (!declaration.ok()) {
                const std::string receipt = record_receipt(
                    *scope, "initialize", params_json, {}, "DENIED", -32002,
                    denial_reason_token(cyber::mcp_federation::declaration_token(
                        declaration.code)));
                std::string message = "Unauthorized: federation role refused";
                if (declaration.code ==
                    cyber::mcp_federation::DeclarationCode::DuplicateAuthority) {
                    message = "Unauthorized: duplicate authority (second authority refused)";
                } else if (declaration.code ==
                           cyber::mcp_federation::DeclarationCode::SelfPromotion) {
                    message = "Unauthorized: subordinate cannot self-promote";
                } else if (declaration.code ==
                           cyber::mcp_federation::DeclarationCode::AuthorityUnknown) {
                    message = "Unauthorized: unknown authority";
                }
                write_rpc_error(id, -32002, message, receipt);
                continue;
            }
            scope->declared_authority  = declared_authority;
            scope->federation_role     = cyber::mcp_federation::role_name(declared_role);
            scope->federation_authority = declared_authority;
            scope->lease_epoch         = federation.lease_epoch_of(scope->session_id);
            /* Version negotiation is recorded per client scope. The server
             * always answers with the revision it implements; the requested
             * revision is echoed with a typed status so an older/newer or
             * malformed request is documented instead of ignored or fatal. */
            std::string requested;
            bool proto_present = false;
            bool proto_malformed = false;
            if (const cyber::json::Value* proto =
                    rpc_member(request, params, "protocolVersion")) {
                proto_present = true;
                if (proto->kind == cyber::json::Value::Kind::String) {
                    requested = proto->text;
                } else {
                    proto_malformed = true;
                }
            }
            scope->requested_protocol  = proto_malformed ? std::string() : requested;
            scope->negotiated_protocol = std::string(kMcpSupportedProtocol);
            if (proto_malformed) {
                scope->protocol_status = "malformed";
            } else if (!proto_present || requested.empty()) {
                scope->protocol_status = "default";
            } else if (requested == scope->negotiated_protocol) {
                scope->protocol_status = "exact";
            } else {
                scope->protocol_status = "server-supported";
            }
            ++scope->initialize_count;
            std::string authority_meta;
            if (authority_id.empty()) {
                authority_meta = "{\"role\":\"NODATA:no-authority-configured\""
                                 ",\"federation_epoch\":" +
                                 std::to_string(federation.global_epoch()) + "}";
            } else {
                authority_meta = "{\"role\":" + jstr(scope->federation_role) +
                                 ",\"id\":" + jstr(authority_id) +
                                 ",\"declared\":" + jstr(declared_authority) +
                                 ",\"lease_required\":true,\"epoch\":" +
                                 std::to_string(declaration.epoch) +
                                 ",\"lease_epoch\":" +
                                 std::to_string(federation.lease_epoch_of(scope->session_id)) +
                                 ",\"federation_epoch\":" +
                                 std::to_string(federation.global_epoch()) + "}";
            }
            const std::string meta =
                "\"client_id\":" + jstr(scope->id) +
                ",\"session_id\":" + jstr(scope->session_id) +
                ",\"isolation\":\"per-client-state-root\"" +
                ",\"protocol\":{\"requested\":" + jstr(scope->requested_protocol) +
                ",\"negotiated\":" + jstr(scope->negotiated_protocol) +
                ",\"status\":" + jstr(scope->protocol_status) + "}" +
                ",\"authority\":" + authority_meta;
            const std::string head =
                "{\"protocolVersion\":\"" + std::string(kMcpSupportedProtocol) + "\","
                "\"serverInfo\":{\"name\":\"cyber-mcp\",\"version\":\"2.0.0\"},"
                "\"capabilities\":{\"tools\":{}},\"_meta\":{" + meta + "}}";
            std::string result = head;
            const std::string receipt = record_receipt(
                *scope, "initialize", params_json, head, "ACCEPTED", 0, {});
            if (!receipt.empty()) {
                result = "{\"protocolVersion\":\"" + std::string(kMcpSupportedProtocol) + "\","
                         "\"serverInfo\":{\"name\":\"cyber-mcp\",\"version\":\"2.0.0\"},"
                         "\"capabilities\":{\"tools\":{}},\"_meta\":{" + meta +
                         ",\"receipt\":" + receipt + "}}";
            }
            out << "{\"jsonrpc\":\"2.0\",\"id\":" << id << ",\"result\":" << result
                << "}\n" << std::flush;
        } else if (method == "tools/list") {
            const auto& tools = cyber::capability::mcp_tool_status();

            /* Optional task scope. Absent -> the full advertisement below is
             * byte-for-byte the historical behaviour. */
            std::string bor_task;
            bool bor_requested = false;
            bool bor_task_malformed = false;
            const cyber::json::Value* task_value =
                rpc_member(request, params, "task");
            if (task_value == nullptr) {
                task_value = rpc_member(request, params, "scope");
            }
            if (task_value != nullptr) {
                bor_requested = true;
                if (task_value->kind == cyber::json::Value::Kind::String) {
                    bor_task = task_value->text;
                } else {
                    bor_task_malformed = true;
                }
            } else if (const char* env_task = std::getenv("CYBER_MCP_TOOL_TASK");
                       env_task != nullptr && env_task[0] != '\0') {
                bor_requested = true;
                bor_task = env_task;
            }

            std::size_t bor_cap = 24;
            bool bor_cap_malformed = false;
            if (const cyber::json::Value* cap_value =
                    rpc_member(request, params, "max_tools")) {
                if (cap_value->kind == cyber::json::Value::Kind::Number &&
                    cap_value->number >= 1.0 && cap_value->number <= 64.0) {
                    bor_cap = static_cast<std::size_t>(cap_value->number);
                } else {
                    bor_cap_malformed = true;
                }
            }

            /* Optional model context window: the offered tool schemas are
             * charged against it so the caller can size Zone C honestly. */
            uint64_t context_budget_tokens = 0;
            bool context_budget_malformed = false;
            if (const cyber::json::Value* budget_value =
                    rpc_member(request, params, "context_budget_tokens")) {
                if (budget_value->kind == cyber::json::Value::Kind::Number &&
                    budget_value->number >= 1.0 &&
                    budget_value->number <= 4000000.0 &&
                    static_cast<double>(static_cast<uint64_t>(budget_value->number)) ==
                        budget_value->number) {
                    context_budget_tokens =
                        static_cast<uint64_t>(budget_value->number);
                } else {
                    context_budget_malformed = true;
                }
            }

            std::vector<std::string> bor_allow;
            bool bor_allow_present = false;
            bool bor_allow_malformed = false;
            if (const cyber::json::Value* allow_value =
                    rpc_member(request, params, "tool_allowlist")) {
                bor_allow_present = true;
                if (allow_value->kind == cyber::json::Value::Kind::Array) {
                    for (const cyber::json::Value& item : allow_value->items) {
                        if (item.kind != cyber::json::Value::Kind::String ||
                            item.text.empty()) {
                            bor_allow_malformed = true;
                            continue;
                        }
                        bor_allow.push_back(item.text);
                    }
                } else {
                    bor_allow_malformed = true;
                }
            }

            BorMenuReceipt bor_receipt;
            TaskMenuReceipt tm_receipt;
            std::set<std::string> bor_offered;
            bool bor_filter = false;
            if (bor_requested) {
                bor_filter = true;
                bor_receipt.task = bor_task;
                bor_receipt.max_tools = bor_cap;

                /* The same advertised catalog the full menu serves, with the
                 * same dispatch classification, so availability in the shortlist
                 * can never disagree with availability in tools/list. */
                std::vector<cyber::context::ToolCandidate> bor_candidates;
                std::set<std::string> bor_names;
                const auto add_candidate =
                    [&](const std::string& name, const std::string& summary,
                        const std::string& nodata_reason) {
                        if (name.empty() || !bor_names.insert(name).second) return;
                        cyber::context::ToolCandidate c;
                        c.id = name;
                        c.summary = summary;
                        c.tags = bor_name_tags(name);
                        c.token_cost =
                            cyber::context::estimate_tokens(name + " " + summary);
                        c.available = nodata_reason.empty();
                        c.nodata_reason = nodata_reason;
                        bor_candidates.push_back(std::move(c));
                    };
                for (const auto& tool : tools) {
                    const ToolDispatchResult d = dispatch_tool(tool.name);
                    const bool routable = route_for(tool.name) != ToolRoute::NoData;
                    const char* desc = cyber::capability::mcp_tool_description(tool.name);
                    add_candidate(tool.name, desc ? desc : "",
                                  (d.outcome == ToolOutcome::IMPLEMENTED && routable)
                                      ? std::string()
                                      : std::string("NODATA:tool-not-implemented"));
                }
                for (const std::string& raw_entry : catalog.tools) {
                    const std::string cname = extract_json_string(raw_entry, "name");
                    const std::string cdesc =
                        extract_json_string(raw_entry, "description");
                    add_candidate(cname, cdesc,
                                  route_for(cname) != ToolRoute::NoData
                                      ? std::string()
                                      : std::string("NODATA:tool-not-implemented"));
                }
                bor_receipt.catalog_size = bor_candidates.size();

                bool task_blank = true;
                for (const char c : bor_task) {
                    if (!std::isspace(static_cast<unsigned char>(c))) {
                        task_blank = false;
                        break;
                    }
                }
                if (bor_task_malformed || task_blank) {
                    bor_receipt.nodata = "NODATA:bor-empty-task";
                } else if (bor_cap_malformed) {
                    bor_receipt.nodata = "NODATA:bor-max-tools-malformed";
                } else if (bor_allow_malformed) {
                    bor_receipt.nodata = "NODATA:bor-allowlist-malformed";
                } else if (catalog.error.rfind("catalog-malformed", 0) == 0) {
                    bor_receipt.nodata = "NODATA:bor-catalog-malformed";
                }

                if (bor_receipt.nodata.empty()) {
                    std::vector<cyber::context::ToolCandidate> pool =
                        bor_candidates;
                    if (bor_allow_present) {
                        std::set<std::string> allow_set;
                        std::set<std::string> known;
                        for (const auto& c : pool) known.insert(c.id);
                        for (const std::string& id : bor_allow) {
                            if (known.count(id) == 0) {
                                bor_receipt.denied.push_back(id);
                                bor_receipt.denials.push_back(
                                    "NODATA:tool-unknown:" + id);
                                bor_receipt.fail_closed = true;
                            } else {
                                allow_set.insert(id);
                            }
                        }
                        std::vector<cyber::context::ToolCandidate> filtered;
                        for (auto& c : pool) {
                            if (allow_set.count(c.id) != 0) {
                                filtered.push_back(std::move(c));
                            }
                        }
                        pool = std::move(filtered);
                        if (pool.empty()) {
                            bor_receipt.nodata = "NODATA:bor-empty-allowlist";
                        }
                    }
                    if (bor_receipt.nodata.empty()) {
                        /* A shortlist is a strict subset of the catalog: when
                         * the requested cap would cover everything, clip one
                         * below it so a full-catalog dump can never be
                         * presented as a shortlisted menu (negative control). */
                        std::size_t effective_cap = bor_cap;
                        if (pool.size() > 1 && effective_cap >= pool.size()) {
                            effective_cap = pool.size() - 1;
                        }
                        cyber::context::BorShortlistOptions bopts;
                        bopts.max_tools = effective_cap;
                        bopts.relevance_weight = 1.0;
                        bopts.cost_weight = 0.002;
                        bopts.overlap_penalty = 0.5;
                        bopts.min_score = 0.05;
                        const cyber::context::BorShortlist shortlist =
                            cyber::context::bor_shortlist_tools(bor_task, pool, bopts);
                        bor_receipt.tools_offered = shortlist.tools_offered;
                        bor_receipt.bor_score = shortlist.bor_score;
                        bor_receipt.overlap_penalty_max =
                            shortlist.overlap_penalty_max;
                        bor_receipt.shortlist_sha256 = shortlist.shortlist_sha256;
                        bor_receipt.nodata = shortlist.nodata;
                        if (shortlist.nodata.empty() &&
                            pool.size() > 1 &&
                            shortlist.tools_offered.size() >= pool.size()) {
                            bor_receipt.negative_control =
                                "full-catalog-dump-rejected";
                            bor_receipt.tools_offered.clear();
                            bor_receipt.shortlist_sha256.clear();
                            bor_receipt.nodata = "NODATA:bor-full-catalog-dump";
                        }
                    }
                }

                /* REQ-43-06 / REQ-39-20: compile the Code-Mode task-scoped
                 * menu through TaskToolMenu. A scoped request is always an
                 * allowlisted, hard-capped subset; structural errors never
                 * fall back to the monolithic catalog. */
                std::vector<cyber::control::ScopedToolDefinition> scoped_catalog;
                scoped_catalog.reserve(bor_candidates.size());
                for (const auto& candidate : bor_candidates) {
                    cyber::control::ScopedToolDefinition def;
                    def.id = candidate.id;
                    def.summary = candidate.summary;
                    def.token_cost = candidate.token_cost;
                    def.available = candidate.available;
                    def.nodata_reason = candidate.nodata_reason;
                    scoped_catalog.push_back(std::move(def));
                }
                tm_receipt.task = bor_task;
                tm_receipt.max_tools = bor_cap;
                const bool upstream_structural_nodata =
                    bor_receipt.nodata == "NODATA:bor-empty-task" ||
                    bor_receipt.nodata == "NODATA:bor-max-tools-malformed" ||
                    bor_receipt.nodata == "NODATA:bor-allowlist-malformed" ||
                    bor_receipt.nodata == "NODATA:bor-catalog-malformed";
                std::vector<std::string> tm_allowlist;
                if (bor_allow_present) {
                    tm_receipt.allowlist_source = "request";
                    tm_allowlist = bor_allow;
                } else {
                    tm_receipt.allowlist_source = "task-shortlist";
                    tm_allowlist = bor_receipt.tools_offered;
                }
                cyber::control::TaskToolMenuOptions tm_options;
                tm_options.max_tools = bor_cap;
                tm_options.fail_closed_on_unknown = true;
                cyber::control::TaskToolMenu tm =
                    cyber::control::compile_task_tool_menu(
                        bor_task, scoped_catalog, tm_allowlist, tm_options);
                if (upstream_structural_nodata) {
                    tm.tools_offered.clear();
                    tm.tools_denied.clear();
                    tm.denials.clear();
                    tm.tokens_offered = 0;
                    tm.bounded = false;
                    tm.fail_closed = true;
                    tm.nodata = bor_receipt.nodata;
                    tm.shortlist_sha256 =
                        cyber::core::sha256_hex("tool-menu.v1");
                } else if (bor_allow_present) {
                    /* Explicit allowlist: TaskToolMenu is the authority. Keep
                     * the strict subset control even when the allowlist names
                     * the entire catalog. */
                    if (scoped_catalog.size() > 1 &&
                        tm.tools_offered.size() >= scoped_catalog.size()) {
                        cyber::control::TaskToolMenuOptions clip_options = tm_options;
                        clip_options.max_tools = scoped_catalog.size() - 1;
                        tm = cyber::control::compile_task_tool_menu(
                            bor_task, scoped_catalog, tm_allowlist, clip_options);
                        tm.bounded = true;
                    }
                    if (tm.tools_offered.empty()) {
                        if (bor_receipt.nodata.empty()) {
                            bor_receipt.nodata =
                                tm.nodata.empty() ? "NODATA:no-tools-offered"
                                                  : tm.nodata;
                        }
                    } else {
                        bor_receipt.tools_offered = tm.tools_offered;
                        bor_receipt.nodata.clear();
                    }
                    std::string bor_canon = "bor-v1\n";
                    for (const std::string& id : bor_receipt.tools_offered) {
                        bor_canon += id + "\n";
                    }
                    bor_receipt.shortlist_sha256 =
                        cyber::core::sha256_hex(bor_canon);
                    for (std::size_t i = 0; i < tm.tools_denied.size(); ++i) {
                        const std::string& denied_id = tm.tools_denied[i];
                        bool already = false;
                        for (const std::string& existing : bor_receipt.denied) {
                            if (existing == denied_id) {
                                already = true;
                                break;
                            }
                        }
                        if (already) continue;
                        bor_receipt.denied.push_back(denied_id);
                        bor_receipt.denials.push_back(
                            i < tm.denials.size() ? tm.denials[i] : std::string());
                        if (i < tm.denials.size() &&
                            tm.denials[i].rfind("NODATA:tool-unknown:", 0) == 0) {
                            bor_receipt.fail_closed = true;
                        }
                    }
                    if (tm.fail_closed) bor_receipt.fail_closed = true;
                } else {
                    /* Task-derived allowlist: the BoR selection order is kept
                     * for the advertised array, but only ids TaskToolMenu
                     * accepts are ever offered. */
                    std::set<std::string> tm_offered;
                    for (const std::string& id : tm.tools_offered) {
                        tm_offered.insert(id);
                    }
                    std::vector<std::string> filtered;
                    for (const std::string& id : bor_receipt.tools_offered) {
                        if (tm_offered.count(id) != 0) filtered.push_back(id);
                    }
                    if (filtered.size() != bor_receipt.tools_offered.size()) {
                        bor_receipt.tools_offered = std::move(filtered);
                        std::string bor_canon = "bor-v1\n";
                        for (const std::string& id : bor_receipt.tools_offered) {
                            bor_canon += id + "\n";
                        }
                        bor_receipt.shortlist_sha256 =
                            cyber::core::sha256_hex(bor_canon);
                    }
                    if (bor_receipt.tools_offered.empty()) {
                        if (tm_offered.empty()) {
                            if (bor_receipt.nodata.empty()) {
                                bor_receipt.nodata =
                                    tm.nodata.empty() ? "NODATA:no-tools-offered"
                                                      : tm.nodata;
                            }
                        } else if (bor_receipt.nodata.empty()) {
                            bor_receipt.tools_offered = tm.tools_offered;
                            std::string bor_canon = "bor-v1\n";
                            for (const std::string& id : bor_receipt.tools_offered) {
                                bor_canon += id + "\n";
                            }
                            bor_receipt.shortlist_sha256 =
                                cyber::core::sha256_hex(bor_canon);
                        }
                    }
                }
                tm_receipt.state = tm.nodata.empty() ? "shortlisted" : tm.nodata;
                tm_receipt.tools_offered = tm.tools_offered;
                tm_receipt.tools_denied = tm.tools_denied;
                tm_receipt.denials = tm.denials;
                tm_receipt.tokens_offered = tm.tokens_offered;
                tm_receipt.tokens_monolithic = tm.tokens_monolithic;
                tm_receipt.bounded = tm.bounded;
                tm_receipt.fail_closed = tm.fail_closed || !tm.nodata.empty();
                tm_receipt.shortlist_sha256 = tm.shortlist_sha256;
                tm_receipt.nodata = tm.nodata;
                if (context_budget_malformed) {
                    tm_receipt.budget_computed = true;
                    tm_receipt.budget_nodata = "NODATA:context-budget-malformed";
                } else if (context_budget_tokens > 0) {
                    const cyber::control::TaskToolBudget budget =
                        cyber::control::allocate_task_tool_budget(
                            tm, context_budget_tokens, 0);
                    tm_receipt.budget_computed        = true;
                    tm_receipt.budget_tokens          = budget.budget_tokens;
                    tm_receipt.budget_remaining_tokens = budget.remaining_tokens;
                    tm_receipt.budget_nodata          = budget.nodata;
                }

                bor_receipt.tools_pruned_count =
                    bor_receipt.catalog_size >= bor_receipt.tools_offered.size()
                        ? bor_receipt.catalog_size - bor_receipt.tools_offered.size()
                        : 0;
                /* The digest is always verifiable, including an empty menu:
                 * it is sha256 of the canonical "bor-v1\n" + offered ids. */
                if (bor_receipt.shortlist_sha256.empty()) {
                    bor_receipt.shortlist_sha256 =
                        cyber::core::sha256_hex("bor-v1\n");
                }
                bor_receipt.state = bor_receipt.nodata.empty()
                                        ? "shortlisted"
                                        : bor_receipt.nodata;
                for (const std::string& id : bor_receipt.tools_offered) {
                    bor_offered.insert(id);
                }
            }

            /* Collect first, emit second: a task-scoped menu is emitted in BoR
             * selection order so the array matches tools_offered[] exactly and
             * shortlist_sha256 binds what the client actually receives. */
            std::vector<std::pair<std::string, std::string>> menu_entries;
            menu_entries.reserve(tools.size() + catalog.tools.size());
            for (size_t i = 0; i < tools.size(); ++i) {
                if (bor_filter && bor_offered.count(tools[i].name) == 0) continue;
                std::ostringstream entry;
                const char* desc = cyber::capability::mcp_tool_description(tools[i].name);
                entry << "{\"name\":\"" << tools[i].name
                      << "\",\"description\":\"" << (desc ? desc : "") << "\"";
                /* MCP requires every tool to carry an inputSchema. The
                 * published schema is the same registry record the dispatch
                 * boundary enforces (property types, required set and
                 * additionalProperties:false), so advertisement and validation
                 * cannot drift. */
                const std::string schema =
                    cyber::capability::mcp_tool_input_schema(tools[i].name);
                if (schema.empty()) {
                    entry << ",\"inputSchema\":{\"type\":\"object\","
                                 "\"properties\":{},\"additionalProperties\":false}";
                } else {
                    entry << ",\"inputSchema\":" << schema;
                }
                /* Every advertised tool states its real dispatch outcome: a
                 * tool with no handler is NODATA here, never silently dead.
                 * "Implemented" in the capability table is necessary but not
                 * sufficient: the tools/call chain must also route the name,
                 * otherwise it would advertise a tool that cannot execute. */
                const ToolDispatchResult d = dispatch_tool(tools[i].name);
                const bool routable = route_for(tools[i].name) != ToolRoute::NoData;
                if (d.outcome == ToolOutcome::IMPLEMENTED && routable) {
                    entry << ",\"state\":\"implemented\"";
                } else if (d.outcome == ToolOutcome::IMPLEMENTED) {
                    entry << ",\"state\":\"NODATA:tool-not-implemented\""
                              << ",\"nodata_reason\":" << jstr("no-dispatch-route");
                } else {
                    entry << ",\"state\":\"NODATA:tool-not-implemented\""
                              << ",\"nodata_reason\":" << jstr(d.message);
                }
                entry << "}";
                menu_entries.emplace_back(tools[i].name, entry.str());
            }
            /* The v3 catalog is an extension surface: a catalog entry that
             * repeats a canonical name would advertise the same tool twice, so
             * it is skipped. Each remaining entry is decorated with the same
             * dispatch state the canonical tools carry - a catalog tool with no
             * tools/call branch is NODATA, never a silent "implemented". */
            std::set<std::string> catalog_seen;
            for (const std::string& raw_entry : catalog.tools) {
                const std::string cname = extract_json_string(raw_entry, "name");
                if (cname.empty()) continue;
                bool duplicate = false;
                for (const auto& t : tools) {
                    if (t.name == cname) { duplicate = true; break; }
                }
                if (duplicate) continue;
                /* Task-scoped: only the shortlist is advertised, and a
                 * repeated catalog name is emitted once. */
                if (bor_filter) {
                    if (bor_offered.count(cname) == 0) continue;
                    if (!catalog_seen.insert(cname).second) continue;
                }
                std::string entry = raw_entry;
                if (entry.empty() || entry.back() != '}') continue;
                entry.pop_back();
                if (route_for(cname) != ToolRoute::NoData) {
                    entry += ",\"state\":\"implemented\"";
                } else {
                    entry += ",\"state\":\"NODATA:tool-not-implemented\""
                             ",\"nodata_reason\":\"no-dispatch-route\"";
                }
                entry += "}";
                menu_entries.emplace_back(cname, std::move(entry));
            }
            std::ostringstream arr;
            arr << "[";
            bool first_tool = true;
            size_t menu_emitted = 0;
            const auto emit_entry = [&](const std::string& entry) {
                if (!first_tool) arr << ",";
                first_tool = false;
                arr << entry;
                ++menu_emitted;
            };
            if (bor_filter) {
                std::map<std::string, std::string> by_name;
                for (auto& item : menu_entries) {
                    by_name.emplace(item.first, std::move(item.second));
                }
                for (const std::string& id : bor_receipt.tools_offered) {
                    const auto it = by_name.find(id);
                    if (it != by_name.end()) emit_entry(it->second);
                }
            } else {
                for (const auto& item : menu_entries) emit_entry(item.second);
            }
            arr << "]";
            const std::string catalog_meta =
                "\"catalog\":{\"state\":" + jstr(catalog_state) +
                ",\"path\":" + jstr(catalog_location.path) +
                ",\"tools\":" + std::to_string(catalog.tools.size()) +
                ",\"advertised\":" + std::to_string(menu_emitted) + "}" +
                (bor_filter ? ",\"bor\":" + bor_receipt_json(bor_receipt) : "") +
                (bor_filter && tm_receipt.state != "not-requested"
                     ? ",\"task_menu\":" + task_menu_receipt_json(tm_receipt)
                     : "");
            const auto scope = client_for(current_client);
            std::string result =
                "{\"tools\":" + arr.str() + ",\"_meta\":{" + catalog_meta + "}}";
            const std::string receipt = record_receipt(
                *scope, "tools/list", params_json_of(params), result, "ACCEPTED", 0, {});
            if (!receipt.empty()) {
                result = "{\"tools\":" + arr.str() + ",\"_meta\":{" + catalog_meta +
                         ",\"receipt\":" + receipt + "}}";
            }
            out << "{\"jsonrpc\":\"2.0\",\"id\":" << id << ",\"result\":" << result
                << "}\n" << std::flush;
        } else if (method == "tools/call") {
            std::shared_ptr<ClientScope> client = client_for(current_client);
            std::string tool;
            std::string args_json;
            /* REQ-43-06: when this call declares a task scope, the decision
             * receipt travels in every successful result's _meta. Empty for an
             * unscoped call, which keeps the historical payload unchanged. */
            std::string scope_meta;
            auto emit_result_with_receipt = [&](std::string result_json,
                                                const std::string& receipt) {
                if (!result_json.empty() && result_json.back() == '}') result_json.pop_back();
                result_json += ",\"_meta\":{\"receipt\":" + receipt;
                if (!scope_meta.empty()) {
                    result_json += ",\"task_scope\":" + scope_meta;
                }
                result_json += "}}";
                out << "{\"jsonrpc\":\"2.0\",\"id\":" << id << ",\"result\":"
                    << result_json << "}\n" << std::flush;
            };
            auto emit_denial = [&](int code, const std::string& message,
                                   const std::string& tool_name, const std::string& args) {
                const std::string receipt = record_receipt(
                    *client, tool_name, args, {}, "DENIED", code,
                    denial_reason_token(message));
                write_rpc_error(id, code, message, receipt);
            };
            auto emit_success = [&](const std::string& result_json,
                                    const std::string& tool_name, const std::string& args) {
                const std::string receipt = record_receipt(
                    *client, tool_name, args, result_json, "ACCEPTED", 0, {});
                emit_result_with_receipt(result_json, receipt);
            };

            if (params == nullptr || params->kind != cyber::json::Value::Kind::Object) {
                emit_denial(-32602,
                            "Invalid params: tools/call requires an object params",
                            "NODATA:no-tool", args_json);
                continue;
            }

            const cyber::json::Value* name_value = rpc_member(request, params, "name");
            if (name_value == nullptr ||
                name_value->kind != cyber::json::Value::Kind::String ||
                name_value->text.empty()) {
                emit_denial(-32602, "Invalid params: tools/call requires a string name",
                            "NODATA:no-tool", args_json);
                continue;
            }
            tool = name_value->text;
            const cyber::json::Value* arguments_value =
                rpc_member(request, params, "arguments");
            if (arguments_value != nullptr) {
                if (arguments_value->kind != cyber::json::Value::Kind::Object) {
                    emit_denial(-32602, "Invalid params: arguments must be a JSON object",
                                tool, args_json);
                    continue;
                }
                if (!cyber::json::serialize(*arguments_value, &args_json)) args_json.clear();
            }
            JsonArgs call_args;
            if (!args_json.empty() && !parse_args_object(args_json, call_args)) {
                emit_denial(-32602, "Invalid params: malformed arguments object",
                            tool, args_json);
                continue;
            }
            /* Session binding and authority/lease (Plan 23 §2/§5,
             * CW_A23_SECOND_AUTHORITY / CW_A23_LEASE_ESCAPE). A presented
             * _meta.session_id must name this connection's hns_* session; a
             * mismatch or malformed value is a receipted -32002 before any
             * handler runs. When this server owns an authority id, the call
             * is session-bound: a missing session is refused too (legacy
             * unscoped calls on a no-authority server stay unchanged). */
            const cyber::json::Value* pmeta = rpc_member(request, params, "_meta");
            bool        session_present   = false;
            bool        session_malformed = false;
            std::string presented_session;
            if (pmeta != nullptr && pmeta->kind == cyber::json::Value::Kind::Object) {
                if (const cyber::json::Value* sid = pmeta->find("session_id")) {
                    session_present = true;
                    if (sid->kind == cyber::json::Value::Kind::String) {
                        presented_session = sid->text;
                    } else {
                        session_malformed = true;
                    }
                }
            }
            if (session_present &&
                (session_malformed || presented_session.empty() ||
                 presented_session != client->session_id)) {
                emit_denial(-32002, "Unauthorized: session mismatch", tool, args_json);
                continue;
            }
            if (!authority_id.empty()) {
                std::string declared = client->declared_authority;
                cyber::mcp_federation::Lease lease;
                bool lease_present   = false;
                bool lease_malformed = false;
                if (pmeta != nullptr && pmeta->kind == cyber::json::Value::Kind::Object) {
                    (void)cyber::json::read_string(*pmeta, "authority", &declared);
                    if (const cyber::json::Value* lv = pmeta->find("lease")) {
                        lease_present = lv->kind == cyber::json::Value::Kind::Object;
                        if (lease_present) {
                            (void)cyber::json::read_string(*lv, "id", &lease.id);
                            (void)cyber::json::read_string(*lv, "subject", &lease.subject);
                            (void)cyber::json::read_string(*lv, "authority", &lease.authority);
                            (void)cyber::json::read_string(*lv, "mutation_class",
                                                          &lease.mutation_class);
                            (void)cyber::json::read_uint64(*lv, "epoch", &lease.epoch);
                            if (!cyber::json::read_uint64(*lv, "expires_ns",
                                                         &lease.expires_ns)) {
                                lease_malformed = true;
                            }
                        } else {
                            lease_malformed = true;
                        }
                    }
                }
                if (!declared.empty() && declared != authority_id) {
                    emit_denial(-32002, "Unauthorized: authority mismatch", tool, args_json);
                    continue;
                }
                const bool mutation =
                    is_control_plan_tool(tool) || is_signed_only_tool(tool);
                /* An expired lease is reported as expired even when other
                 * binding fields are also wrong: it is never usable, and the
                 * denial taxonomy names the most specific fatal reason. */
                if (mutation && lease_present && !lease_malformed &&
                    lease.expires_ns != 0 && lease.expires_ns <= cyber::core::now_ns()) {
                    emit_denial(-32002, "Unauthorized: lease expired", tool, args_json);
                    continue;
                }
                /* Session binding precedes lease admission: a lease presented
                 * on another connection's session is never consumed. */
                if (!session_present) {
                    emit_denial(-32002, "Unauthorized: session mismatch (missing)", tool,
                                args_json);
                    continue;
                }
                if (mutation) {
                    const cyber::mcp_federation::Role role =
                        federation.role_of(client->session_id);
                    if (role != cyber::mcp_federation::Role::Authority) {
                        emit_denial(-32002,
                                    role == cyber::mcp_federation::Role::Subordinate
                                        ? "Unauthorized: subordinate cannot mutate"
                                        : "Unauthorized: authority role required",
                                    tool, args_json);
                        continue;
                    }
                    if (declared != authority_id) {
                        emit_denial(-32002, "Unauthorized: authority undeclared", tool,
                                    args_json);
                        continue;
                    }
                    if (!lease_present && !lease_malformed) {
                        emit_denial(-32002, "Unauthorized: lease required", tool, args_json);
                        continue;
                    }
                    if (lease_malformed) {
                        emit_denial(-32002, "Unauthorized: lease invalid", tool, args_json);
                        continue;
                    }
                    const cyber::mcp_federation::LeaseDecision decision =
                        federation.admit_lease(client->session_id, lease,
                                               cyber::core::now_ns());
                    if (!decision.ok()) {
                        std::string message = "Unauthorized: lease invalid";
                        switch (decision.code) {
                            case cyber::mcp_federation::LeaseCode::Expired:
                                message = "Unauthorized: lease expired";
                                break;
                            case cyber::mcp_federation::LeaseCode::Replayed:
                                message = "Unauthorized: lease replayed";
                                break;
                            case cyber::mcp_federation::LeaseCode::EpochStale:
                                message = "Unauthorized: lease epoch stale";
                                break;
                            case cyber::mcp_federation::LeaseCode::SubjectMismatch:
                                message = "Unauthorized: lease subject mismatch";
                                break;
                            case cyber::mcp_federation::LeaseCode::AuthorityMismatch:
                                message = "Unauthorized: lease authority mismatch";
                                break;
                            case cyber::mcp_federation::LeaseCode::Revoked:
                                message = "Unauthorized: lease revoked";
                                break;
                            case cyber::mcp_federation::LeaseCode::SubordinateDenied:
                                message = "Unauthorized: subordinate cannot mutate";
                                break;
                            case cyber::mcp_federation::LeaseCode::NotDeclared:
                                message = "Unauthorized: authority undeclared";
                                break;
                            case cyber::mcp_federation::LeaseCode::Malformed:
                            case cyber::mcp_federation::LeaseCode::NoLease:
                            case cyber::mcp_federation::LeaseCode::Ok:
                                break;
                        }
                        emit_denial(-32002, message, tool, args_json);
                        continue;
                    }
                    client->lease_epoch = decision.epoch;
                    client->lease_id    = lease.id;
                }
            }
            /* REQ-43-06 call-time scope authority. `tools/list` already scopes
             * what a task may see; this makes the same scope binding on what it
             * may call. Opt-in: no task scope in the request keeps the call
             * unscoped and byte-compatible. A malformed scope is -32602 typed
             * NODATA; an out-of-scope tool is -32001 DENY and never reaches a
             * handler. The decision receipt is attached to allowed results. */
            {
                cyber::control::TaskScopedToolsConfig scope_cfg;
                bool        scope_requested = false;
                std::string scope_err;
                const cyber::json::Value* meta_scope = nullptr;
                if (pmeta != nullptr &&
                    pmeta->kind == cyber::json::Value::Kind::Object) {
                    meta_scope = pmeta->find("task_scope");
                }
                if (meta_scope != nullptr) {
                    scope_requested = true;
                    std::string text;
                    if (meta_scope->kind != cyber::json::Value::Kind::Object ||
                        !cyber::json::serialize(*meta_scope, &text)) {
                        scope_err = "NODATA:task-scope-config-not-object";
                    } else {
                        (void)cyber::control::TaskScopedToolsConfig::from_json(
                            text, &scope_cfg, &scope_err);
                    }
                } else {
                    const cyber::json::Value* task_value =
                        rpc_member(request, params, "task");
                    if (task_value == nullptr) {
                        task_value = rpc_member(request, params, "scope");
                    }
                    if (task_value != nullptr) {
                        scope_requested = true;
                        if (task_value->kind != cyber::json::Value::Kind::String) {
                            scope_err = "NODATA:task-scope-config-type:task";
                        } else {
                            cyber::json::Value obj;
                            obj.kind = cyber::json::Value::Kind::Object;
                            obj.fields.emplace_back("task", *task_value);
                            if (const cyber::json::Value* allow =
                                    rpc_member(request, params, "tool_allowlist")) {
                                obj.fields.emplace_back("tool_allowlist", *allow);
                            }
                            if (const cyber::json::Value* cap =
                                    rpc_member(request, params, "max_tools")) {
                                obj.fields.emplace_back("max_tools", *cap);
                            }
                            std::string text;
                            if (!cyber::json::serialize(obj, &text)) {
                                scope_err = "NODATA:task-scope-config-json";
                            } else {
                                (void)cyber::control::TaskScopedToolsConfig::from_json(
                                    text, &scope_cfg, &scope_err);
                            }
                        }
                    }
                }
                if (scope_requested) {
                    if (!scope_err.empty()) {
                        emit_denial(-32602, scope_err, tool, args_json);
                        continue;
                    }
                    /* The same advertised catalog tools/list serves, with the
                     * same availability classification, so a tool can never be
                     * offered and then denied as unknown (or vice versa). */
                    std::vector<cyber::control::ScopedToolDefinition> scope_catalog;
                    std::set<std::string> scope_seen;
                    const auto add_scope_tool =
                        [&](const std::string& name, const std::string& summary,
                            bool available, const std::string& nodata_reason) {
                            if (name.empty() || !scope_seen.insert(name).second) return;
                            cyber::control::ScopedToolDefinition def;
                            def.id            = name;
                            def.summary       = summary;
                            def.token_cost    = cyber::context::estimate_tokens(
                                name + " " + summary);
                            def.available     = available;
                            def.nodata_reason = nodata_reason;
                            scope_catalog.push_back(std::move(def));
                        };
                    for (const auto& advertised : cyber::capability::mcp_tool_status()) {
                        const ToolDispatchResult d = dispatch_tool(advertised.name);
                        const bool routable =
                            route_for(advertised.name) != ToolRoute::NoData;
                        const char* desc =
                            cyber::capability::mcp_tool_description(advertised.name);
                        add_scope_tool(advertised.name, desc ? desc : "",
                                       d.outcome == ToolOutcome::IMPLEMENTED && routable,
                                       "NODATA:tool-not-implemented");
                    }
                    for (const std::string& raw_entry : catalog.tools) {
                        const std::string cname =
                            extract_json_string(raw_entry, "name");
                        add_scope_tool(
                            cname,
                            extract_json_string(raw_entry, "description"),
                            route_for(cname) != ToolRoute::NoData,
                            "NODATA:tool-not-implemented");
                    }
                    const cyber::control::TaskScopeDecision decision =
                        cyber::control::authorize_task_scoped_tool(
                            scope_cfg, scope_catalog, tool);
                    scope_meta = cyber::control::task_scope_decision_json(decision);
                    if (!decision.allowed) {
                        emit_denial(-32001, decision.reason, tool, args_json);
                        continue;
                    }
                }
            }
            /* The dispatch boundary validates against the tool's registry
             * schema: unknown key, wrong type or missing required is -32602
             * naming the key, before any handler or backend runs. */
            std::string schema_error;
            if (!validate_tool_arguments(tool, args_json, schema_error)) {
                emit_denial(-32602, schema_error, tool, args_json);
                continue;
            }
            /* U08 airlock at the single entry: every tool argument is
             * untrusted data and is screened before any handler can use it as
             * a prompt, path, query or seed. `raw` also carries nested
             * object/array tokens, so a string hidden inside one is screened
             * too. A quarantined span refuses the whole call and the raw text
             * never reaches a prompt or a shell. */
            std::string airlock_error;
            for (const auto& [key, value] : call_args.raw) {
                if (!guard_string_arg(value, key, airlock_error)) break;
            }
            if (!airlock_error.empty()) {
                emit_denial(-32001, airlock_error, tool, args_json);
                continue;
            }
            const std::string scoped_client =
                call_args.get("client_id", current_client);
            /* A session-bound call may not target another client scope: the
             * presented session belongs to this connection's scope only. */
            if (session_present &&
                sanitize_client_id(scoped_client) != client->id) {
                emit_denial(-32002, "Unauthorized: session mismatch", tool, args_json);
                continue;
            }
            client = client_for(scoped_client);
            if (session_present && presented_session != client->session_id) {
                emit_denial(-32002, "Unauthorized: session mismatch", tool, args_json);
                continue;
            }
            ++client->tool_calls;
            /* client_id selected the scope above; handlers never see it as a
             * tool-specific argument. */
            const std::string handler_args = arguments_without_client_selector(args_json);

            const ToolDispatchResult dispatch = dispatch_tool(tool);
            const ToolRoute route = route_for(tool);
            /* Startup-side work is tool-time work: initialize and tools/list
             * have already answered, so a slow or refused lattice start / a
             * bad provider table can only affect this call, never the
             * handshake. Both are idempotent and typed on failure. */
            ensure_lattice_started();
            ensure_provider_registry();
            /* Lazy index gate: the first lattice-backed call performs one
             * bounded sync. If it cannot publish an epoch, answer with the
             * typed reason instead of handing a partial graph to the handler. */
            if (lattice_started && tool_needs_lattice(tool)) {
                if (!ensure_lattice_indexed(lattice, lattice_index)) {
                    std::string reason;
                    {
                        std::lock_guard<std::mutex> lk(lattice_index.mu);
                        reason = lattice_index.reason;
                    }
                    emit_denial(-32001, reason, tool, handler_args);
                    continue;
                }
            }
            auto read_ctx = [&]() {
                /* The daemon may start after the MCP server: retry the
                 * read-only attach instead of pinning the first NODATA. */
                if (!ring.attached()) {
                    std::string ring_err;
                    ring.attach(ring_path, ring_err);
                }
                McpReadContext c;
                c.lattice   = lattice_started ? &lattice : nullptr;
                c.lattice_index = lattice_started ? &lattice_index : nullptr;
                c.wal       = daemon_ledger.present() ? &daemon_ledger : nullptr;
                c.projector = &projector;
                c.ring      = ring.attached() ? &ring : nullptr;
                c.client    = client.get();
                c.repo_root = repo_root;
                c.fleet_db_path = fleet_db_path;
                c.frontier_db_path = cyber::storage::derive_frontier_db_path(daemon_db_path);
                c.limits    = provider_limits.get();
                c.provider  = provider_name;
                c.model     = provider_model;
                return c;
            };
            if (is_signed_only_tool(tool)) {
                McpReadContext ctx = read_ctx();
                const ToolExecResult exec = execute_read_tool(tool, handler_args, ctx);
                if (!exec.ok) {
                    emit_denial(exec.error_code, exec.error_message, tool, handler_args);
                } else {
                    const std::string result =
                        "{\"isError\":false,\"content\":[{\"type\":\"text\",\"text\":" +
                        jstr(exec.result_json) + "}],\"structuredContent\":" +
                        exec.result_json + "}";
                    emit_success(result, tool, handler_args);
                }
                continue;
            }
            /* Advertised-but-unimplemented tools are a typed NODATA. A tool
             * dispatched locally but not yet in the capability table (the
             * federation surface) is still callable; tools/list advertisement
             * requires the src/core/capability.cpp registration. */
            if (dispatch.outcome != ToolOutcome::IMPLEMENTED && route == ToolRoute::NoData) {
                const bool advertised = is_advertised_tool(tool) || catalog_declares(tool);
                /* A name the capability table does not know (-32601) but the
                 * catalog declares is an advertised NODATA, not "not found".
                 * A canonical NoData tool keeps its specific typed reason. */
                const bool promote = advertised && dispatch.error_code == -32601;
                emit_denial(promote ? -32001 : dispatch.error_code,
                            promote ? std::string("NODATA:no-dispatch-route")
                                    : dispatch.message,
                            tool, handler_args);
                continue;
            }
            switch (route_for(tool)) {
                case ToolRoute::ControlPlan: {
                    const ToolExecResult exec = execute_tool(tool, handler_args, ensure_control_wal());
                    if (!exec.ok) {
                        emit_denial(exec.error_code, exec.error_message, tool, handler_args);
                    } else {
                        /* The ABI control receipt travels in the MCP extension
                         * payload of the legacy per-tool receipt; carry it
                         * into the session receipt. */
                        std::string abi_receipt;
                        const auto legacy = cyber::json::parse(exec.receipt_json);
                        const cyber::json::Value* legacy_payload = nullptr;
                        if (legacy.ok) {
                            if (const cyber::json::Value* metrics =
                                    legacy.value.find("metrics");
                                metrics != nullptr &&
                                metrics->kind == cyber::json::Value::Kind::Array &&
                                !metrics->items.empty()) {
                                legacy_payload = metrics->items.front().find("payload");
                            }
                        }
                        if (legacy_payload != nullptr) {
                            if (const cyber::json::Value* cr =
                                    legacy_payload->find("control_receipt")) {
                                (void)cyber::json::serialize(*cr, &abi_receipt);
                            }
                        }
                        const std::string receipt = record_receipt(
                            *client, tool, handler_args, exec.result_json, "ACCEPTED", 0,
                            {}, abi_receipt);
                        const std::string result =
                            "{\"isError\":false,\"content\":[{\"type\":\"text\",\"text\":" +
                            jstr(receipt) + "}],\"structuredContent\":" + receipt + "}";
                        emit_result_with_receipt(result, receipt);
                    }
                    break;
                }
                case ToolRoute::Inspection: {
                    McpReadContext ctx = read_ctx();
                    const ToolExecResult exec = execute_read_tool(tool, handler_args, ctx);
                    if (!exec.ok) {
                        emit_denial(exec.error_code, exec.error_message, tool, handler_args);
                    } else {
                        const std::string result =
                            "{\"isError\":false,\"content\":[{\"type\":\"text\",\"text\":" +
                            jstr(exec.result_json) + "}],\"structuredContent\":" +
                            exec.result_json + "}";
                        emit_success(result, tool, handler_args);
                    }
                    break;
                }
                case ToolRoute::Direct: {
                    switch (*direct_kind_for(tool)) {
                        case DirectKind::Status: {
                            McpReadContext sctx = read_ctx();
                            StatusInputs si;
                            si.ring      = sctx.ring;
                            si.ledger    = sctx.wal;
                            si.ring_path = ring_path;
                            si.ledger_path = daemon_db_path;
                            si.client_id = client->id;
                            si.kg_epoch = lattice.graph_epoch();
                            si.live_nodes = lattice.live_node_count();
                            si.stale_nodes = lattice.stale_node_count();
                            si.tesseract_generation =
                                lattice.tesseract_root().current_generation_id();
                            {
                                std::lock_guard<std::mutex> lk(lattice_index.mu);
                                si.lattice_state   = lattice_index.reason;
                                si.lattice_files   = lattice_index.files;
                                si.lattice_sync_ms = lattice_index.elapsed_ms;
                            }
                            si.catalog_state = catalog_state;
                            si.catalog_path  = catalog_location.path;
                            si.catalog_tools = catalog.tools.size();
                            const std::string status = build_status_json(si);
                            const std::string result =
                                "{\"isError\":false,\"content\":[{\"type\":\"text\",\"text\":" +
                                jstr(status) + "}],\"structuredContent\":" + status + "}";
                            emit_success(result, tool, handler_args);
                            break;
                        }
                        case DirectKind::Tesseract: {
                            const auto view = lattice.project_live_view(4u, 32u);
                            const auto& r   = view.loss_receipt;
                            const auto frep = cyber::tesseract::FalsifierSuite::run_all(lattice.tesseract_root());
                            const auto mat  = cyber::tesseract::evaluate_maturity(frep);
                            const std::string text =
                                "generation=" + std::to_string(r.source_generation_id) +
                                " sha256=" + r.source_sha256.substr(0, 16) +
                                " deep_syms=" + std::to_string(lattice.deep_symbol_graph().nodes.size()) +
                                " total_entities=" + std::to_string(r.total_entities) +
                                " emitted=" + std::to_string(r.emitted_entities) +
                                " dropped=" + std::to_string(r.dropped_entities) +
                                " lossless=" + (r.lossless ? "true" : "false") +
                                " receipt_sha=" + r.receipt_sha256.substr(0, 16) +
                                " falsifiers=" + std::to_string(frep.passed_count) + "/" +
                                std::to_string(frep.total_count) +
                                " maturity=" + std::string(cyber::tesseract::maturity_level_name(mat));
                            emit_success("{\"content\":[{\"type\":\"text\",\"text\":" +
                                             jstr(text) + "}]}",
                                         tool, handler_args);
                            break;
                        }
                        case DirectKind::HpcAudit: {
                            std::string bin;
                            if (const cyber::json::Value* b = rpc_member(request, params, "binary")) {
                                if (b->kind == cyber::json::Value::Kind::String) bin = b->text;
                            }
                            const auto rep  = lattice.run_live_hpc_audit(bin);
                            const auto proc = cyber::hpc::DeepSymbolGraphIngestor::ingest_live_proc_telemetry();
                            const std::string text =
                                "symbols=" + std::to_string(lattice.deep_symbol_graph().nodes.size()) +
                                " antipatterns=" + std::to_string(lattice.deep_symbol_graph().antipatterns.size()) +
                                " findings=" + std::to_string(rep.findings.size()) +
                                " min_ricci=" + std::to_string(rep.curvature.min_forman_ricci) +
                                " bottlenecks=" + std::to_string(rep.curvature.bottleneck_edges.size()) +
                                " proc_rss_kb=" + std::to_string(proc.rss_kb) +
                                " proc_syscr=" + std::to_string(proc.syscr) +
                                " proc_syscw=" + std::to_string(proc.syscw);
                            emit_success("{\"content\":[{\"type\":\"text\",\"text\":" +
                                             jstr(text) + "}]}",
                                         tool, handler_args);
                            break;
                        }
                        case DirectKind::MinimaxGan: {
                            const auto rep = lattice.run_live_minimax_gan(4u);
                            const std::string text =
                                "rounds=" + std::to_string(rep.rounds.size()) +
                                " auroc=" + std::to_string(rep.initial_heldout_auroc) + "->" +
                                std::to_string(rep.final_heldout_auroc) +
                                " f1=" + std::to_string(rep.initial_heldout_f1) + "->" +
                                std::to_string(rep.final_heldout_f1) +
                                " evasions=" + std::to_string(rep.total_evasions_discovered) +
                                " antibodies=" + std::to_string(rep.antibodies.size()) +
                                " findings=" + std::to_string(rep.findings.size()) +
                                " tesseract_gen=" +
                                std::to_string(lattice.tesseract_root().current_generation_id());
                            emit_success("{\"content\":[{\"type\":\"text\",\"text\":" +
                                             jstr(text) + "}]}",
                                         tool, handler_args);
                            break;
                        }
                        case DirectKind::Chat: {
                            McpReadContext chat_ctx = read_ctx();
                            const ToolExecResult exec =
                                execute_chat_tool(handler_args, chat_ctx, *client);
                            if (!exec.ok) {
                                emit_denial(exec.error_code, exec.error_message, tool,
                                            handler_args);
                            } else {
                                const std::string result =
                                    "{\"isError\":false,\"content\":[{\"type\":\"text\",\"text\":" +
                                    jstr(exec.result_json) + "}],\"structuredContent\":" +
                                    exec.result_json + "}";
                                emit_success(result, tool, handler_args);
                            }
                            break;
                        }
                        case DirectKind::Sabotage: {
                            auto r = cyber::fortress::run_honeypot_suite("oracles");
                            const std::string text =
                                "caught=" + std::to_string(r.caught_positive) + "/" +
                                std::to_string(r.total_positive) +
                                " fp=" + std::to_string(r.false_positives) + " " +
                                cyber::fortress::honeypot_result_json(r);
                            emit_success("{\"content\":[{\"type\":\"text\",\"text\":" +
                                             jstr(text) + "}]}",
                                         tool, handler_args);
                            break;
                        }
                        case DirectKind::Gan72: {
                            cyber::assurance::GranularGanSuite suite;
                            auto rep = suite.run(cyber::assurance::GanTier::FAST_INCREMENTAL);
                            const std::string text =
                                "planes=" + std::to_string(rep.passed_planes) + "/" +
                                std::to_string(rep.total_planes) +
                                " ms=" + std::to_string(rep.total_duration_ms);
                            emit_success("{\"content\":[{\"type\":\"text\",\"text\":" +
                                             jstr(text) + "}]}",
                                         tool, handler_args);
                            break;
                        }
                        case DirectKind::Gsn: {
                            auto gsn = cyber::assurance::GsnAssuranceEngine::build_canonical_24();
                            auto rep = gsn.derive();
                            const std::string text =
                                std::string("root=") + cyber::assurance::to_string(rep.root_state) +
                                " nodes=" + std::to_string(rep.total_nodes);
                            emit_success("{\"content\":[{\"type\":\"text\",\"text\":" +
                                             jstr(text) + "}]}",
                                         tool, handler_args);
                            break;
                        }
                        case DirectKind::Ratchets: {
                            cyber::assurance::G0RatchetInputs in{};
                            in.harness_root = ".";
                            in.scaling_workload = [](size_t n) { uint64_t acc = 0; for (size_t i = 0; i < n; ++i) acc += (i * 2654435761ULL) ^ (i >> 3); volatile uint64_t sink = acc; (void)sink; };
                            auto rep = cyber::assurance::G0RatchetSuite::run_all(in);
                            const std::string text =
                                "ratchets=" + std::to_string(rep.passed_count) + "/" +
                                std::to_string(rep.results.size());
                            emit_success("{\"content\":[{\"type\":\"text\",\"text\":" +
                                             jstr(text) + "}]}",
                                         tool, handler_args);
                            break;
                        }
                        case DirectKind::KgUnwired: {
                            std::string repo;
                            if (const cyber::json::Value* r = rpc_member(request, params, "repo")) {
                                if (r->kind == cyber::json::Value::Kind::String) repo = r->text;
                            }
                            const std::string target_repo = repo.empty() ? repo_root : repo;
                            auto rep = cyber::adapter::compute_liveness_detailed(target_repo);
                            const std::string text =
                                "total=" + std::to_string(rep.total_symbols()) +
                                " live=" + std::to_string(rep.product_live_count) +
                                " orphans=" + std::to_string(rep.orphan_count);
                            emit_success("{\"content\":[{\"type\":\"text\",\"text\":" +
                                             jstr(text) + "}]}",
                                         tool, handler_args);
                            break;
                        }
                    }
                    break;
                }
                case ToolRoute::SignedOnly:
                case ToolRoute::NoData:
                    /* Unreachable for a well-formed advertised set: tools/list
                     * marks a non-routable name NODATA, and anything that is
                     * not advertised fails "Tool not found" above. If it is
                     * ever reached, answer with the same typed absence instead
                     * of an internal error. */
                    emit_denial(-32001, "NODATA:no-dispatch-route", tool, handler_args);
                    break;
            }
        } else {
            write_rpc_error(id, -32601, "Method not found");
        }
        } catch (const std::exception& e) {
            write_rpc_error(id, -32603,
                            std::string("NODATA:internal:") + e.what());
        }
    }
    out.flush();
    };

    /* Transport-independent teardown, run once after the message stream ends
     * (stdin EOF, listener EOF, or a signal). */
    auto shutdown_runtime = [&]() {
        if (lattice_started) {
            cyber::kg::LiveKgRegistry::global().unregister_daemon("mcp_live");
        }

        /* Bounded shutdown of the inotify watcher. stop() joins the watcher
         * thread, which can be inside a full-repo sync_delta() when EOF arrives;
         * an unbounded join would keep a client that already closed its stdin
         * waiting on work whose result nobody can read. Once the stream is
         * flushed, cap the wait and exit 0 rather than block forever. No
         * busy-wait: the stopper signals a condition variable. */
        std::mutex              done_mu;
        std::condition_variable done_cv;
        bool                    done = false;
        std::thread stopper([&] {
            lattice.stop();
            {
                std::lock_guard<std::mutex> lk(done_mu);
                done = true;
            }
            done_cv.notify_one();
        });
        {
            std::unique_lock<std::mutex> lk(done_mu);
            if (!done_cv.wait_for(lk, std::chrono::seconds(5), [&] { return done; })) {
                /* The watcher did not stop in time. Skip destructors (they would
                 * join it again) and leave with the flushed output intact. */
                std::_Exit(0);
            }
        }
        stopper.join();
    };

    /* Wait on a listener plus stdin. Stdin EOF is the shutdown signal for the
     * socket transports (the same EOF that ends the stdio loop), so a client
     * that closes its bridge stops the server instead of leaking it. Only a
     * pipe/file/socket stdin is watched: a terminal must keep its operator
     * input, and /dev/null is not a lifecycle signal. */
    auto wait_for_connection = [&](int listen_fd) -> int {
        struct stat stdin_stat {};
        const bool watch_stdin =
            ::fstat(STDIN_FILENO, &stdin_stat) == 0 &&
            (S_ISFIFO(stdin_stat.st_mode) || S_ISREG(stdin_stat.st_mode) ||
             S_ISSOCK(stdin_stat.st_mode));
        for (;;) {
            struct pollfd pfds[2] {};
            pfds[0].fd     = listen_fd;
            pfds[0].events = POLLIN;
            if (watch_stdin) {
                pfds[1].fd     = STDIN_FILENO;
                pfds[1].events = POLLIN;
            } else {
                pfds[1].fd = -1;
            }
            const int rc = ::poll(pfds, 2, -1);
            if (rc < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            if (watch_stdin && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                char drain[256];
                const ssize_t n = ::read(STDIN_FILENO, drain, sizeof drain);
                if (n <= 0) return -1;
            }
            if ((pfds[0].revents & POLLIN) != 0) {
                const int conn = ::accept(listen_fd, nullptr, nullptr);
                if (conn >= 0) {
                    (void)::fcntl(conn, F_SETFD, FD_CLOEXEC);
                    return conn;
                }
            }
        }
    };

    if (transport.kind == McpTransport::Stdio) {
        run_stream(std::cin, std::cout);
        std::cout.flush();
        shutdown_runtime();
        return 0;
    }

    if (transport.kind == McpTransport::Uds) {
        std::string err;
        const int listen_fd = listen_uds(transport.uds_path, err);
        if (listen_fd < 0) {
            std::fprintf(stderr, "cyber-mcp: %s\n", err.c_str());
            shutdown_runtime();
            return 2;
        }
        std::fprintf(stderr, "cyber-mcp: transport=uds path=%s\n",
                     transport.uds_path.c_str());
        for (;;) {
            const int conn = wait_for_connection(listen_fd);
            if (conn < 0) break;
            FdStreamBuf sbuf(conn, transport.request_timeout_ms,
                             transport.max_message_bytes);
            std::istream reader(&sbuf);
            std::ostream writer(&sbuf);
            run_stream(reader, writer);
            writer.flush();
            if (sbuf.timed_out()) {
                const std::string receipt = record_receipt(
                    *client_for(current_client), "NODATA:incomplete-request", {}, {},
                    "TIMEOUT", -32001, "request-timeout");
                writer << "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32001,"
                          "\"message\":\"NODATA:request-timeout\",\"data\":{\"receipt\":"
                       << receipt << "}}}\n";
                writer.flush();
            } else if (sbuf.too_large()) {
                const std::string receipt = record_receipt(
                    *client_for(current_client), "NODATA:oversized-request", {}, {},
                    "DENIED", -32603, "message-too-large");
                writer << "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,"
                          "\"message\":\"NODATA:message-too-large\",\"data\":{\"receipt\":"
                       << receipt << "}}}\n";
                writer.flush();
            }
            ::close(conn);
        }
        ::close(listen_fd);
        (void)::unlink(transport.uds_path.c_str());
        shutdown_runtime();
        return 0;
    }

    /* Streamable HTTP (Plan 23 §3, REQ-A23-01): bounded POST endpoint with
     * optional one-shot SSE response framing, Mcp-Session-Id binding,
     * MCP-Protocol-Version and Origin validation, and bearer auth. A GET
     * server->client stream stays typed NODATA; DELETE is a lease cut, not a
     * full session termination. TLS is refused at startup, never downgraded. */
    /* Verified TLS/mTLS context, built before the listener binds: a bad
     * chain, mismatched key or unloadable CA exits here and no plaintext
     * socket is ever opened (CW_A23_TLS_DOWNGRADE). */
    std::optional<cyber::tls::TlsContext> tls_context;
    if (transport.tls_requested) {
        cyber::tls::TlsConfig tls_config;
        tls_config.cert_file           = transport.tls_cert;
        tls_config.key_file            = transport.tls_key;
        tls_config.ca_file             = transport.tls_ca;
        tls_config.require_client_cert = !transport.tls_ca.empty();
        cyber::tls::TlsOutcome tls_outcome;
        auto context = cyber::tls::TlsContext::server(tls_config, tls_outcome);
        if (!context.valid()) {
            std::fprintf(stderr, "cyber-mcp: %s (no plaintext fallback)\n",
                         tls_outcome.token().c_str());
            shutdown_runtime();
            return 2;
        }
        tls_context = std::move(context);
    }
    const bool tls_active = tls_context.has_value();

    uint16_t bound_port = transport.listen_port;
    std::string listen_err;
    const int listen_fd = listen_tcp(transport.listen_host, transport.listen_port,
                                     bound_port, listen_err);
    if (listen_fd < 0) {
        std::fprintf(stderr, "cyber-mcp: %s\n", listen_err.c_str());
        shutdown_runtime();
        return 2;
    }
    std::fprintf(stderr, "cyber-mcp: transport=http listen=%s:%u%s%s\n",
                 transport.listen_host.c_str(), static_cast<unsigned>(bound_port),
                 transport.auth_token.empty() ? "" : " auth=bearer",
                 tls_active ? (transport.tls_ca.empty() ? " tls=server-auth"
                                                       : " tls=mtls")
                            : "");
    auto find_client_by_session = [&](const std::string& sid) -> std::shared_ptr<ClientScope> {
        if (sid.empty()) return nullptr;
        for (auto& entry : clients) {
            if (entry.second->session_id == sid) return entry.second;
        }
        return nullptr;
    };
    for (;;) {
        HttpConn conn;
        conn.fd = wait_for_connection(listen_fd);
        if (conn.fd < 0) break;
        if (tls_active) {
            cyber::tls::TlsOutcome tls_outcome;
            conn.tls = cyber::tls::TlsConnection::accept(*tls_context, conn.fd, tls_outcome);
            if (!conn.tls.valid()) {
                std::fprintf(stderr, "cyber-mcp: %s\n", tls_outcome.token().c_str());
                ::close(conn.fd);
                conn.fd = -1;
                continue;
            }
            conn.tls_active = true;
            current_peer_identity.clear();
            cyber::tls::TlsConnection::PeerIdentity identity;
            if (conn.tls.peer_identity(identity).ok() && !identity.sha256_fingerprint.empty()) {
                current_peer_identity = identity.sha256_fingerprint;
                std::fprintf(stderr, "cyber-mcp: tls peer=%s sha256=%s\n",
                             identity.subject.c_str(),
                             identity.sha256_fingerprint.c_str());
            }
        }
        HttpRequest req;
        std::string http_err;
        const auto session_header_for = [&]() {
            return "Mcp-Session-Id: " + client_for(current_client)->session_id + "\r\n";
        };
        const auto respond_error = [&](int status, const char* reason, int code,
                                       const std::string& message,
                                       const std::string& extra) {
            http_respond(conn, status, reason,
                         "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":" +
                             std::to_string(code) + ",\"message\":" + jstr(message) +
                             "}}",
                         extra);
        };
        if (!read_http_request(conn, transport.request_timeout_ms,
                               transport.max_message_bytes, req, http_err)) {
            respond_error(400, "Bad Request", -32700, http_err, {});
            conn.close();
            continue;
        }
        /* DNS-rebinding guard before any state is touched. */
        if (!cyber::mcp_transport::origin_allowed(http_header(req, "origin"))) {
            respond_error(403, "Forbidden", -32004, "NODATA:origin-rejected",
                          session_header_for());
            conn.close();
            continue;
        }
        const std::string protocol_header = http_header(req, "mcp-protocol-version");
        if (!protocol_header.empty() &&
            protocol_header != std::string(kMcpSupportedProtocol)) {
            respond_error(400, "Bad Request", -32600,
                          "NODATA:unsupported-protocol-version:" + protocol_header,
                          session_header_for());
            conn.close();
            continue;
        }
        /* Accept: a present header must admit JSON or SSE; only an SSE-only
         * request gets an event-stream body. */
        bool accept_present = false;
        bool accept_json    = false;
        bool accept_sse     = false;
        {
            const std::string accept = http_header(req, "accept");
            accept_present = !accept.empty();
            size_t pos = 0;
            while (pos <= accept.size() && !accept.empty()) {
                size_t comma = accept.find(',', pos);
                if (comma == std::string::npos) comma = accept.size();
                std::string item = accept.substr(pos, comma - pos);
                const auto trim = [](std::string& s) {
                    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
                        s.erase(s.begin());
                    }
                    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
                        s.pop_back();
                    }
                };
                trim(item);
                if (const size_t semi = item.find(';'); semi != std::string::npos) {
                    item.resize(semi);
                    trim(item);
                }
                if (item == "application/json" || item == "application/*" || item == "*/*") {
                    accept_json = true;
                } else if (item == "text/event-stream") {
                    accept_sse = true;
                }
                if (comma == accept.size()) break;
                pos = comma + 1;
            }
        }
        if (accept_present && !accept_json && !accept_sse) {
            respond_error(406, "Not Acceptable", -32600,
                          "NODATA:accept-unsupported (application/json or text/event-stream)",
                          session_header_for());
            conn.close();
            continue;
        }
        const bool respond_sse = accept_sse && !accept_json;
        if (!transport.auth_token.empty()) {
            const std::string auth = http_header(req, "authorization");
            const std::string prefix = "Bearer ";
            const bool authorized =
                auth.rfind(prefix, 0) == 0 &&
                constant_time_equal(std::string_view(auth).substr(prefix.size()),
                                    transport.auth_token);
            if (!authorized) {
                const std::string receipt = record_receipt(
                    *client_for(current_client), "http/auth", {}, {}, "DENIED",
                    -32002, "missing-bearer-token");
                http_respond(conn, 401, "Unauthorized",
                             "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32002,"
                             "\"message\":\"Unauthorized: bearer credential required\","
                             "\"data\":{\"receipt\":" + receipt + "}}}",
                             session_header_for() + "WWW-Authenticate: Bearer\r\n");
                conn.close();
                continue;
            }
        }
        /* Mcp-Session-Id binds the request to an existing hns_* session. An
         * unknown id is 404 (MCP Streamable HTTP), never a silent new scope. */
        const std::string presented_session = http_header(req, "mcp-session-id");
        if (!presented_session.empty()) {
            const auto bound = find_client_by_session(presented_session);
            if (!bound) {
                respond_error(404, "Not Found", -32001, "NODATA:session-not-found",
                              session_header_for());
                conn.close();
                continue;
            }
            current_client = bound->id;
        }
        if (req.method == "GET") {
            respond_error(405, "Method Not Allowed", -32001,
                          "NODATA:server-sse-stream-not-implemented",
                          session_header_for() + "Allow: POST, DELETE\r\n");
            conn.close();
            continue;
        }
        if (req.method == "DELETE") {
            if (presented_session.empty()) {
                respond_error(400, "Bad Request", -32600,
                              "NODATA:session-header-required", session_header_for());
                conn.close();
                continue;
            }
            const auto bound = find_client_by_session(presented_session);
            if (!bound) {
                respond_error(404, "Not Found", -32001, "NODATA:session-not-found",
                              session_header_for());
                conn.close();
                continue;
            }
            const bool cut = federation.cut(bound->session_id);
            const std::string body =
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":{\"cut\":" +
                std::string(cut ? "true" : "false") + ",\"epoch\":" +
                std::to_string(federation.revoked_through(bound->session_id)) +
                ",\"state\":\"NODATA:session-termination-lease-cut-only\"}}";
            http_respond(conn, 200, "OK", body, session_header_for());
            conn.close();
            continue;
        }
        if (req.method != "POST") {
            respond_error(405, "Method Not Allowed", -32600,
                          "Invalid request: HTTP POST required",
                          session_header_for() + "Allow: POST, DELETE\r\n");
            conn.close();
            continue;
        }
        std::istringstream body_in(req.body);
        std::ostringstream body_out;
        run_stream(body_in, body_out);
        const std::string response = body_out.str();
        /* initialize may have switched the client scope: the session header
         * names the session the body actually used. */
        const std::string session_header = session_header_for();
        if (response.empty()) {
            http_respond(conn, 202, "Accepted", "", session_header);
        } else if (respond_sse) {
            std::string sse;
            size_t start = 0;
            while (start < response.size()) {
                size_t nl = response.find('\n', start);
                if (nl == std::string::npos) nl = response.size();
                std::string line = response.substr(start, nl - start);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (!line.empty()) sse += "event: message\ndata: " + line + "\n\n";
                start = nl + 1;
            }
            http_respond(conn, 200, "OK", sse,
                         session_header + "Cache-Control: no-cache\r\n",
                         "text/event-stream");
        } else {
            http_respond(conn, 200, "OK", response, session_header);
        }
        conn.close();
    }
    ::close(listen_fd);
    shutdown_runtime();
    return 0;
}
#endif // CYBER_MCP_NO_MAIN
