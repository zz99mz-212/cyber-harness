#include "cyber/harness_abi.h"
#include "cyber/auth_sign.hpp"

#include "rss_budget.hpp"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

/* Reuse the real MCP dispatch table without its main().
 *
 * Excluding main() leaves helpers that only the MCP entry point calls without
 * a caller in this TU, which -Werror turns into an unused-function failure.
 * They stay reachable in the shipped cyber-mcp binary, so suppress that single
 * warning here rather than dropping the code under test. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#define CYBER_MCP_NO_MAIN
#include "../src/surfaces/cyber_mcp.cpp"
#pragma GCC diagnostic pop

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)   \
                      << "\n";                                                        \
            return false;                                                             \
        }                                                                             \
    } while (0)

std::string hex_signature(char fill = 'a') { return std::string(64, fill); }

/* A throwaway operator key outside the repo (mode 600) so the signed-command
 * tests exercise the real HMAC path. Restores any previous key path. */
class OperatorKey {
public:
    OperatorKey() {
        if (const char* previous = std::getenv("CYBER_OPERATOR_KEY_FILE")) {
            had_previous_ = true;
            previous_     = previous;
        }
        std::error_code ec;
        const std::filesystem::path dir = std::filesystem::temp_directory_path(ec);
        path_ = ((ec ? std::filesystem::path("/tmp") : dir) /
                 ("cyber_b9_key_" + cyber::core::generate_hns_id())).string();
        {
            std::ofstream out(path_, std::ios::binary);
            out << "truthfulness-operator-key-0123456789abcdef";
        }
        std::filesystem::permissions(
            path_, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
            std::filesystem::perm_options::replace, ec);
        ::setenv("CYBER_OPERATOR_KEY_FILE", path_.c_str(), 1);
    }
    ~OperatorKey() {
        if (had_previous_) {
            ::setenv("CYBER_OPERATOR_KEY_FILE", previous_.c_str(), 1);
        } else {
            ::unsetenv("CYBER_OPERATOR_KEY_FILE");
        }
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }
    OperatorKey(const OperatorKey&) = delete;
    OperatorKey& operator=(const OperatorKey&) = delete;

private:
    std::string path_;
    std::string previous_;
    bool        had_previous_ = false;
};

/* Mirrors the canonical MCP tool table in src/core/capability.cpp - the single
 * source of truth. 60 advertised = 57 implemented + 3 typed NoData. The totals
 * are pinned on purpose: a silently dropped or reclassified tool must fail. */
constexpr size_t kMcpAdvertisedTools  = 60;
constexpr size_t kMcpImplementedTools = 57;
constexpr size_t kMcpNoDataTools      = 3;
static_assert(kMcpImplementedTools + kMcpNoDataTools == kMcpAdvertisedTools,
              "implemented + NoData must account for every advertised MCP tool");

bool contains(const char* haystack, const char* needle) {
    return std::strstr(haystack, needle) != nullptr;
}

/* -------------------------------------------------------------------------
 * Control ABI: unsigned or malformed payloads must never be ACCEPTED.
 * ------------------------------------------------------------------------- */
bool test_control_submit_rejects_unsigned_and_malformed() {
    char receipt[2048]{};

    const std::string unsigned_cmd = "{\"command\":\"PAUSE\",\"signer\":\"operator\"}";
    int rc = cyber_control_submit(unsigned_cmd.data(),
                                  static_cast<uint32_t>(unsigned_cmd.size()),
                                  receipt, sizeof(receipt));
    CHECK(rc == CYBER_ABI_EREJECT, "unsigned command must be rejected with EREJECT");
    CHECK(!contains(receipt, "\"verdict\":\"ACCEPTED\""), "unsigned command must not get an ACCEPTED receipt");
    CHECK(contains(receipt, "\"verdict\":\"NODATA:"), "unsigned command must get a typed NODATA receipt");

    const char* malformed = "{\"command\":\"PAUSE\",";
    rc = cyber_control_submit(malformed, static_cast<uint32_t>(std::strlen(malformed)),
                              receipt, sizeof(receipt));
    CHECK(rc == CYBER_ABI_EMALFORMED, "malformed JSON must be rejected with EMALFORMED");
    CHECK(!contains(receipt, "\"verdict\":\"ACCEPTED\""), "malformed JSON must not get an ACCEPTED receipt");

    const std::string not_object = "[\"PAUSE\"]";
    rc = cyber_control_submit(not_object.data(), static_cast<uint32_t>(not_object.size()),
                              receipt, sizeof(receipt));
    CHECK(rc == CYBER_ABI_EMALFORMED, "non-object payload must be rejected with EMALFORMED");

    const std::string short_sig =
        "{\"command\":\"PAUSE\",\"signer\":\"operator\",\"signature\":\"" + hex_signature('a').substr(1) + "\"}";
    rc = cyber_control_submit(short_sig.data(), static_cast<uint32_t>(short_sig.size()),
                              receipt, sizeof(receipt));
    CHECK(rc == CYBER_ABI_EREJECT, "short signature must be rejected");

    const std::string non_hex_sig =
        "{\"command\":\"PAUSE\",\"signer\":\"operator\",\"signature\":\"" + std::string(64, 'z') + "\"}";
    rc = cyber_control_submit(non_hex_sig.data(), static_cast<uint32_t>(non_hex_sig.size()),
                              receipt, sizeof(receipt));
    CHECK(rc == CYBER_ABI_EREJECT, "non-hex signature must be rejected");

    const std::string no_signer =
        "{\"command\":\"PAUSE\",\"signature\":\"" + hex_signature() + "\"}";
    rc = cyber_control_submit(no_signer.data(), static_cast<uint32_t>(no_signer.size()),
                              receipt, sizeof(receipt));
    CHECK(rc == CYBER_ABI_EREJECT, "missing signer must be rejected");

    const std::string unknown_cmd =
        "{\"command\":\"FORMAT_EVERYTHING\",\"signer\":\"operator\",\"signature\":\"" + hex_signature() + "\"}";
    rc = cyber_control_submit(unknown_cmd.data(), static_cast<uint32_t>(unknown_cmd.size()),
                              receipt, sizeof(receipt));
    CHECK(rc == CYBER_ABI_EREJECT, "unrecognized command must be rejected");

    return true;
}

/* -------------------------------------------------------------------------
 * Control ABI: a command is accepted only after the operator-key HMAC
 * verifies. A missing key or a tampered MAC fails closed with a typed receipt.
 * ------------------------------------------------------------------------- */
bool test_control_submit_accepts_signed_structure() {
    /* No usable key: EREJECT with a typed NODATA receipt, never ACCEPTED. */
    {
        const char* saved = std::getenv("CYBER_OPERATOR_KEY_FILE");
        const std::string saved_path = saved != nullptr ? saved : std::string();
        ::setenv("CYBER_OPERATOR_KEY_FILE", "/nonexistent/cyber-b9-operator.key", 1);
        char receipt[2048]{};
        const std::string cmd =
            "{\"command\":\"PAUSE\",\"signer\":\"operator\",\"signature\":\"" +
            hex_signature('b') + "\"}";
        const int rc = cyber_control_submit(cmd.data(), static_cast<uint32_t>(cmd.size()),
                                            receipt, sizeof(receipt));
        if (saved != nullptr) ::setenv("CYBER_OPERATOR_KEY_FILE", saved_path.c_str(), 1);
        else ::unsetenv("CYBER_OPERATOR_KEY_FILE");
        CHECK(rc == CYBER_ABI_EREJECT, "missing operator key must reject, never accept");
        CHECK(contains(receipt, "\"verdict\":\"NODATA:"), "missing-key receipt is typed NODATA");
        CHECK(contains(receipt, "EREJECT:key-unavailable"),
              "missing-key receipt names the unavailable key");
    }

    OperatorKey key;
    const auto env = cyber::auth::sign_envelope(
        cyber::auth::canonical_control_payload("PAUSE", "operator"), 0);
    CHECK(env.has_value(), "fixture key must sign a PAUSE envelope");

    char receipt[2048]{};
    const std::string signed_cmd =
        "{\"command\":\"PAUSE\",\"signer\":\"operator\",\"signature\":\"" +
        env->hmac_sha256_hex + "\"}";
    const int rc = cyber_control_submit(signed_cmd.data(),
                                        static_cast<uint32_t>(signed_cmd.size()),
                                        receipt, sizeof(receipt));
    CHECK(rc > 0, "validly signed command must be accepted");
    CHECK(contains(receipt, "\"verdict\":\"ACCEPTED\""), "signed command receipt must be ACCEPTED");
    CHECK(contains(receipt, "VERIFIED:hmac-sha256"),
          "receipt may claim verification only for a checked HMAC");
    CHECK(contains(receipt, "cyber.receipt.v3"), "receipt schema must be cyber.receipt.v3");

    /* One flipped hex digit is a tampered MAC, not a pass. */
    std::string tampered = env->hmac_sha256_hex;
    tampered[0] = tampered[0] == 'a' ? 'b' : 'a';
    char tampered_receipt[2048]{};
    const std::string tampered_cmd =
        "{\"command\":\"PAUSE\",\"signer\":\"operator\",\"signature\":\"" + tampered + "\"}";
    const int tampered_rc = cyber_control_submit(
        tampered_cmd.data(), static_cast<uint32_t>(tampered_cmd.size()),
        tampered_receipt, sizeof(tampered_receipt));
    CHECK(tampered_rc == CYBER_ABI_EREJECT, "tampered MAC must be rejected");
    CHECK(contains(tampered_receipt, "RED:hmac-mismatch-tampered"),
          "tampered MAC receipt is RED");
    return true;
}

/* -------------------------------------------------------------------------
 * MCP: every advertised tool is either implemented or explicitly NODATA.
 * ------------------------------------------------------------------------- */
bool test_mcp_dispatch_table_is_honest() {
    int implemented = 0;
    int nodata = 0;
    for (const auto& def : cyber::capability::mcp_tool_status()) {
        const ToolDispatchResult r = dispatch_tool(def.name);
        CHECK(r.outcome != ToolOutcome::UNKNOWN, "advertised tool must not be UNKNOWN");
        if (r.outcome == ToolOutcome::IMPLEMENTED) {
            CHECK(r.error_code == 0, "implemented tool must not carry an error code");
            ++implemented;
        } else {
            CHECK(r.outcome == ToolOutcome::NODATA, "unimplemented advertised tool must be NODATA");
            CHECK(r.error_code == -32001, "NODATA tools must use -32001");
            CHECK(r.message.rfind("NODATA:", 0) == 0, "NODATA message must say NODATA");
            ++nodata;
        }
    }
    CHECK(implemented + nodata ==
              static_cast<int>(cyber::capability::mcp_tool_status().size()),
          "all advertised tools must be classified");
    CHECK(nodata > 0, "test must observe at least one explicitly unimplemented tool");
    CHECK(implemented > 0, "test must observe at least one implemented tool");
    return true;
}

bool test_mcp_unimplemented_tool_is_not_success() {
    const ToolDispatchResult r = dispatch_tool("harness_model_leaderboard");
    CHECK(r.outcome == ToolOutcome::NODATA, "unimplemented tool must be NODATA");
    CHECK(r.error_code == -32001, "unimplemented tool must use -32001");
    CHECK(r.error_code != 0, "unimplemented tool must never report a zero success code");
    CHECK(r.message == "NODATA:no-calibrated-leaderboard-data",
          "unimplemented tool message must state the precise missing backend");
    return true;
}

/* -------------------------------------------------------------------------
 * PLAN/CONTROL tools: signed-only, durable, receipted.
 * ------------------------------------------------------------------------- */

struct TempDb {
    std::string path;
    TempDb() {
        std::error_code ec;
        std::filesystem::path dir = std::filesystem::temp_directory_path(ec);
        if (ec) dir = "/tmp";
        path = (dir / ("cyber_b9_" + cyber::core::generate_hns_id() + ".db")).string();
    }
    ~TempDb() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path + "-wal", ec);
        std::filesystem::remove(path + "-shm", ec);
    }
    TempDb(const TempDb&) = delete;
    TempDb& operator=(const TempDb&) = delete;
};

/* A tiny real source tree for the live-KG fixture: one file, one struct, one
 * caller/callee pair. The daemon ingests it exactly like a production repo. */
struct TempRepo {
    std::string path;
    TempRepo() {
        std::error_code ec;
        std::filesystem::path dir = std::filesystem::temp_directory_path(ec);
        if (ec) dir = "/tmp";
        path = (dir / ("cyber_b11_kg_" + cyber::core::generate_hns_id())).string();
        std::filesystem::create_directories(path, ec);
        std::ofstream out(path + "/sample.cpp");
        out << "#include <cstdint>\n"
               "struct Sample { int a; int b; };\n"
               "int helper(int x) { return x + 1; }\n"
               "int caller(int y) { return helper(y) * 2; }\n";
    }
    ~TempRepo() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    TempRepo(const TempRepo&) = delete;
    TempRepo& operator=(const TempRepo&) = delete;
};

std::string find_source_root() {
    for (const char* candidate : {".", "..", "../.."}) {
        std::error_code ec;
        if (std::filesystem::exists(
                std::filesystem::path(candidate) / "include/cyber/kg.hpp", ec)) {
            return candidate;
        }
    }
    return ".";
}

int64_t count_rows(cyber::storage::AsyncWalWriter& wal, const std::string& table) {
    auto reader = wal.open_reader();
    int64_t n = -1;
    std::string err;
    if (reader.query_int64("SELECT COUNT(*) FROM " + table, n, &err) != SQLITE_OK) return -1;
    return n;
}

int64_t ledger_rows(cyber::storage::AsyncWalWriter& wal) {
    int64_t total = 0;
    for (const char* table : {"events", "mission_clauses", "objectives", "tasks",
                              "custom_phase_dags", "daemon_state"}) {
        total += count_rows(wal, table);
    }
    return total;
}

std::string signed_args(const std::string& tool, const std::string& extra = {}) {
    JsonArgs parsed;
    if (!extra.empty()) (void)parse_args_object("{" + extra + "}", parsed);
    /* Sign exactly the envelope the ABI reconstructs from tool + arguments:
     * default key id, host hardware fingerprint and Lamport sequence 0. */
    const auto env = cyber::auth::sign_envelope(
        cyber::auth::canonical_control_payload(abi_command_for(tool, parsed), "operator"), 0);
    std::string out = "{\"signer\":\"operator\",\"signature\":\"" +
                      (env ? env->hmac_sha256_hex : std::string()) + "\"";
    if (!extra.empty()) out += "," + extra;
    out += "}";
    return out;
}

bool test_control_plan_tools_reject_unsigned() {
    TempDb db;
    cyber::storage::AsyncWalWriter wal(db.path, true);

    struct Case { const char* tool; const char* args; };
    const Case cases[] = {
        {"harness_set_objective",  "{\"objective_id\":\"O1\",\"title\":\"t\",\"text\":\"c\"}"},
        {"harness_set_narrative",  "{\"text\":\"mission\"}"},
        {"harness_update_reward",  "{\"objective_id\":\"O1\",\"reward_weight\":0.5}"},
        {"harness_enqueue_task",   "{\"phase\":\"P3\",\"granularity\":\"FILE\",\"file\":\"a.cpp\"}"},
        {"harness_control",        "{\"verb\":\"PAUSE\"}"},
        {"harness_phase_dag_set",  "{\"dag_id\":\"d\",\"name\":\"n\",\"spec\":\"A:;B:A\"}"},
        {"harness_sync_narratives","{}"},
    };
    for (const auto& c : cases) {
        const int64_t before = ledger_rows(wal);
        const ToolExecResult r = execute_tool(c.tool, c.args, &wal);
        CHECK(!r.ok, "unsigned mutation must fail");
        CHECK(r.error_code == -32002, "unsigned mutation must be -32002");
        CHECK(r.receipt_json.empty(), "unsigned mutation must not produce an ACCEPTED receipt");
        CHECK(ledger_rows(wal) == before, "unsigned mutation must write nothing");
    }

    /* A malformed signature is refused identically. */
    const int64_t before = ledger_rows(wal);
    const ToolExecResult bad = execute_tool(
        "harness_control",
        "{\"verb\":\"PAUSE\",\"signer\":\"operator\",\"signature\":\"" + std::string(64, 'z') + "\"}",
        &wal);
    CHECK(!bad.ok && bad.error_code == -32002, "non-hex signature must be -32002");
    CHECK(ledger_rows(wal) == before, "non-hex signature must write nothing");
    return true;
}

bool test_control_plan_tools_signed_succeed_with_receipt() {
    TempDb db;
    cyber::storage::AsyncWalWriter wal(db.path, true);
    OperatorKey key;

    struct Case { const char* tool; std::string args; };
    const Case cases[] = {
        {"harness_set_narrative", signed_args("harness_set_narrative", "\"text\":\"mission alpha\"")},
        {"harness_set_objective", signed_args("harness_set_objective", "\"objective_id\":\"OBJ-1\",\"title\":\"t\",\"target_metric\":\"m\",\"text\":\"clause text\",\"reward_weight\":0.5")},
        {"harness_update_reward", signed_args("harness_update_reward", "\"objective_id\":\"OBJ-1\",\"reward_weight\":0.25")},
        {"harness_enqueue_task",  signed_args("harness_enqueue_task", "\"phase\":\"P3\",\"granularity\":\"FILE\",\"file\":\"src/x.cpp\",\"symbol\":\"foo\"")},
        {"harness_control",       signed_args("harness_control", "\"verb\":\"PAUSE\"")},
        {"harness_phase_dag_set", signed_args("harness_phase_dag_set", "\"dag_id\":\"d1\",\"name\":\"n\",\"spec\":\"P0:;P1:P0;P2:P1\"")},
        {"harness_sync_narratives", signed_args("harness_sync_narratives")},
    };
    for (const auto& c : cases) {
        const ToolExecResult r = execute_tool(c.tool, c.args, &wal);
        CHECK(r.ok, std::string("signed call must succeed: ") + c.tool + " " + r.error_message);
        CHECK(r.receipt_json.find("cyber.receipt.v3") != std::string::npos,
              "receipt must be receipt.v3-shaped");
        CHECK(r.receipt_json.find("\"verdict\":\"ACCEPTED\"") != std::string::npos,
              "receipt verdict must be ACCEPTED");
        CHECK(r.receipt_json.find("\"hns_id\":\"hns_") != std::string::npos,
              "receipt must carry an hns-style session id");
        CHECK(r.receipt_json.find("\"tool\":\"" + std::string(c.tool) + "\"") != std::string::npos,
              "receipt names the tool");
        CHECK(r.receipt_json.find("\"args_sha256\"") != std::string::npos,
              "receipt carries the args hash");
        CHECK(r.receipt_json.find("\"result_sha256\"") != std::string::npos,
              "receipt carries the result hash");
    }

    CHECK(count_rows(wal, "mission_clauses") >= 1, "narrative persisted a mission clause");
    CHECK(count_rows(wal, "objectives") == 1, "objective persisted");
    CHECK(count_rows(wal, "tasks") == 1, "task persisted");
    CHECK(count_rows(wal, "custom_phase_dags") == 1, "phase DAG persisted");
    CHECK(count_rows(wal, "events") >= 7, "every signed mutation appended a ledger event");
    return true;
}

bool test_control_plan_cyclic_dag_rejected() {
    TempDb db;
    cyber::storage::AsyncWalWriter wal(db.path, true);
    OperatorKey key;
    const ToolExecResult r = execute_tool(
        "harness_phase_dag_set",
        signed_args("harness_phase_dag_set",
                    "\"dag_id\":\"cyc\",\"name\":\"cyc\",\"spec\":\"A:B;B:A\""), &wal);
    CHECK(!r.ok, "cyclic phase DAG must be rejected");
    CHECK(r.error_code == -32602, "cyclic phase DAG is an invalid-params error");
    CHECK(count_rows(wal, "custom_phase_dags") == 0, "rejected DAG must not persist");
    return true;
}

bool test_control_plan_enqueue_dedupes() {
    TempDb db;
    cyber::storage::AsyncWalWriter wal(db.path, true);
    OperatorKey key;
    const std::string args = signed_args(
        "harness_enqueue_task",
        "\"phase\":\"P4\",\"granularity\":\"SYMBOL\",\"file\":\"src/y.cpp\",\"symbol\":\"bar\"");
    const ToolExecResult first = execute_tool("harness_enqueue_task", args, &wal);
    const ToolExecResult second = execute_tool("harness_enqueue_task", args, &wal);
    CHECK(first.ok && second.ok, "both enqueue calls succeed");
    CHECK(first.result_json.find("\"deduplicated\":false") != std::string::npos,
          "first enqueue inserts");
    CHECK(second.result_json.find("\"deduplicated\":true") != std::string::npos,
          "second enqueue dedupes");
    CHECK(count_rows(wal, "tasks") == 1, "dedup key keeps exactly one task");

    const ToolExecResult failed = execute_tool(
        "harness_enqueue_task",
        signed_args("harness_enqueue_task",
                    "\"phase\":\"P4\",\"granularity\":\"FILE\",\"file\":\"src/z.cpp\",\"status\":\"FAILED\""),
        &wal);
    CHECK(!failed.ok && failed.error_code == -32602,
          "FAILED task without failure_reason is rejected");
    return true;
}

bool test_control_plan_classification_matches_dispatch() {
    size_t implemented = 0;
    size_t nodata = 0;
    for (const auto& def : cyber::capability::mcp_tool_status()) {
        bool cap_implemented = false;
        bool found = false;
        for (const auto& t : cyber::capability::mcp_tool_status()) {
            if (def.name == t.name) {
                cap_implemented = t.implemented;
                found = true;
                break;
            }
        }
        CHECK(found, "advertised tool must appear in the classification table");
        const ToolDispatchResult d = dispatch_tool(def.name);
        CHECK((d.outcome == ToolOutcome::IMPLEMENTED) == cap_implemented,
              "classification table must match the dispatch branch");
        if (d.outcome == ToolOutcome::IMPLEMENTED) {
            ++implemented;
        } else {
            CHECK(d.outcome == ToolOutcome::NODATA, "unimplemented tool must be typed NODATA");
            ++nodata;
        }
    }
    CHECK(implemented == kMcpImplementedTools, "57 tools are implemented");
    CHECK(nodata == kMcpNoDataTools, "3 tools remain explicit NODATA");
    CHECK(implemented + nodata == cyber::capability::mcp_tool_status().size(),
          "every advertised tool is classified");
    return true;
}

bool test_mcp_unknown_tool_is_method_error() {
    const ToolDispatchResult r = dispatch_tool("harness_not_a_real_tool");
    CHECK(r.outcome == ToolOutcome::UNKNOWN, "non-advertised tool must be UNKNOWN");
    CHECK(r.error_code == -32601, "unknown tool must use the standard -32601 error");
    return true;
}

/* -------------------------------------------------------------------------
 * R34-02: one canonical table drives advertisement, classification and
 * dispatch. No advertised tool lacks a branch; no branch is unadvertised.
 * ------------------------------------------------------------------------- */
bool test_mcp_registry_dispatch_coverage() {
    const auto& tools = cyber::capability::mcp_tool_status();
    CHECK(tools.size() == kMcpAdvertisedTools, "60 advertised tools");

    size_t implemented = 0;
    for (const auto& t : tools) {
        CHECK(dispatch_tool(t.name).outcome != ToolOutcome::UNKNOWN,
              "advertised tool is dispatch-known: " + t.name);
        const char* desc = cyber::capability::mcp_tool_description(t.name);
        CHECK(desc != nullptr && desc[0] != '\0',
              "advertised tool has a canonical description: " + t.name);
        if (t.implemented) {
            ++implemented;
            CHECK(has_dispatch_branch(t.name),
                  "implemented tool must have a dispatch branch: " + t.name);
            if (route_for(t.name) == ToolRoute::Direct) {
                CHECK(direct_kind_for(t.name).has_value(),
                      "direct tool must resolve to a handler kind: " + t.name);
            }
        } else {
            CHECK(dispatch_tool(t.name).outcome == ToolOutcome::NODATA,
                  "unimplemented tool is typed NODATA: " + t.name);
        }
    }
    CHECK(implemented == kMcpImplementedTools, "57 tools are implemented");

    /* No branch exists for a name that is not advertised. */
    CHECK(!has_dispatch_branch("harness_planted_no_branch"),
          "a non-advertised name has no dispatch branch");

    /* A planted advertised-but-implemented tool with no branch must be
     * detected by the same invariant the loop above applies. */
    std::vector<cyber::capability::McpToolStatus> planted = tools;
    planted.push_back({"harness_planted_no_branch", true, {}});
    size_t violations = 0;
    for (const auto& t : planted) {
        if (t.implemented && !has_dispatch_branch(t.name)) ++violations;
    }
    CHECK(violations == 1, "planted tool with no dispatch branch is caught");
    return true;
}

bool test_mcp_tool_names_have_one_source() {
    const std::string root = find_source_root();
    auto read = [](const std::string& path) {
        std::ifstream ifs(path, std::ios::binary);
        std::ostringstream oss;
        oss << ifs.rdbuf();
        return oss.str();
    };
    auto count = [](const std::string& hay, const std::string& needle) {
        size_t n = 0;
        for (size_t pos = hay.find(needle); pos != std::string::npos;
             pos = hay.find(needle, pos + needle.size())) {
            ++n;
        }
        return n;
    };

    const std::string mcp = read(root + "/src/surfaces/cyber_mcp.cpp");
    const std::string cap = read(root + "/src/core/capability.cpp");
    CHECK(!mcp.empty() && !cap.empty(), "tool source files are readable");

    /* The old second name list is gone, and table initializers exist only in
     * the canonical capability table. */
    CHECK(mcp.find("kCanonical44Tools") == std::string::npos,
          "cyber_mcp.cpp no longer holds a duplicate tool name table");
    CHECK(mcp.find("McpToolDef") == std::string::npos,
          "cyber_mcp.cpp no longer holds a duplicate tool definition struct");
    CHECK(count(mcp, "{\"harness_") == 0,
          "cyber_mcp.cpp contains no tool-name table initializer");
    CHECK(count(cap, "{\"harness_") == kMcpAdvertisedTools,
          "capability.cpp holds exactly one 60-entry canonical table");
    return true;
}

/* -------------------------------------------------------------------------
 * READ-ONLY / INSPECTION tools: each advertised implementation must execute
 * against a real fixture and return a verdict-bearing structured result.
 * ------------------------------------------------------------------------- */

/* The live lattice's startup memory guard bounds GROWTH above the pre-start
 * baseline: default baseline + 192 MiB, while an explicit
 * CYBER_LATTICE_REPLAY_MAX_MIB value is an absolute process-RSS cap used for
 * deterministic tiny-limit refusal. Under a sanitizer the guard would measure
 * the shadow mapping: measured on this host, same fixture, native rss at the
 * guard 13,404 KiB; current-build ASan startup child measured 909,364 /
 * 910,112 KiB (888.1 MiB, ~875.0 MiB delta) vs older 646,496 KiB. A finite
 * 1024 MiB allowance gives a 1216 MiB ASan ceiling with headroom for
 * load/redzone variation while the 1 MiB negative control still trips.
 * Native keeps the product default untouched. TSan is calibrated in the same
 * lane (0 = not measured, native default applies). */
const test_support::RssBudget kLatticeStartRssBudget{192 * test_support::kMib,
                                                     1024 * test_support::kMib,
                                                     0,
                                                     "truthfulness live-kg startup RSS"};

/* Sets the lattice memory limits for the scope and restores them afterwards. */
struct LatticeMemoryEnv {
    bool had_replay = false;
    bool had_sync   = false;
    std::string replay;
    std::string sync;
    LatticeMemoryEnv() {
        if (const char* p = std::getenv("CYBER_LATTICE_REPLAY_MAX_MIB")) {
            had_replay = true;
            replay     = p;
        }
        if (const char* p = std::getenv("CYBER_LATTICE_SYNC_MAX_MIB")) {
            had_sync = true;
            sync     = p;
        }
    }
    ~LatticeMemoryEnv() { restore(); }
    void restore() const {
        if (had_replay) ::setenv("CYBER_LATTICE_REPLAY_MAX_MIB", replay.c_str(), 1);
        else ::unsetenv("CYBER_LATTICE_REPLAY_MAX_MIB");
        if (had_sync) ::setenv("CYBER_LATTICE_SYNC_MAX_MIB", sync.c_str(), 1);
        else ::unsetenv("CYBER_LATTICE_SYNC_MAX_MIB");
    }
    static void set_limit(std::uint64_t mib) {
        const std::string v = std::to_string(mib);
        ::setenv("CYBER_LATTICE_REPLAY_MAX_MIB", v.c_str(), 1);
        ::setenv("CYBER_LATTICE_SYNC_MAX_MIB", v.c_str(), 1);
    }
};

bool test_inspection_tools_execute_on_fixture() {
    TempDb db;
    /* The writer creates the SQLite fixture; the MCP context below only ever
     * observes it read-only through a private snapshot (ReadOnlyLedger). */
    cyber::storage::AsyncWalWriter wal(db.path, true);
    TempRepo repo;
    LatticeMemoryEnv mem_env;
    kLatticeStartRssBudget.report();
    std::printf("[RSS-BUDGET] %s: effective_ceiling=%.1f MiB\n", kLatticeStartRssBudget.label,
                kLatticeStartRssBudget.ceiling_mib());
    const bool use_sanitizer_ceiling = kLatticeStartRssBudget.allowance_bytes() > 0;
    const std::uint64_t effective_limit_mib =
        kLatticeStartRssBudget.ceiling_bytes() / test_support::kMib;
    if (use_sanitizer_ceiling) {
        LatticeMemoryEnv::set_limit(effective_limit_mib);
    }
    /* Negative control (cut-wire): a 1 MiB explicit absolute limit must still
     * be refused at any baseline, so the raised ceiling cannot have disabled
     * the guard. Restore the scope's environment before the real daemon. */
    {
        cyber::kg::SemanticLatticeDaemon probe(repo.path, "b11_test_ctl");
        LatticeMemoryEnv::set_limit(1);
        const bool probe_started = probe.start();
        if (use_sanitizer_ceiling) LatticeMemoryEnv::set_limit(effective_limit_mib);
        else mem_env.restore();
        CHECK(!probe_started, "the startup memory guard still refuses a 1 MiB limit");
        CHECK(!probe.is_running(), "a refused daemon is not running");
    }
    cyber::kg::SemanticLatticeDaemon lattice(repo.path, "b11_test");
    CHECK(lattice.start(), "fixture live KG starts");
    lattice.sync_delta();
    cyber::upgrade::ChatEventProjector projector;
    ReadOnlyLedger ledger(db.path);
    McpReadContext ctx{};
    ctx.lattice   = &lattice;
    ctx.wal       = &ledger;
    ctx.projector = &projector;
    ctx.repo_root = find_source_root();

    std::string cid;
    lattice.with_read_lock([&](const cyber::kg::HyperKG& kg, const auto&, const auto&) {
        if (kg.total_node_count() > 0) cid = kg.node(0).cid;
        return 0;
    });
    CHECK(!cid.empty(), "fixture KG ingested at least one node");

    const std::vector<std::pair<std::string, std::string>> cases = {
        {"harness_v3_telemetry", "{}"},
        {"harness_native_session_telemetry", "{}"},
        {"harness_logs_tail", "{}"},
        {"harness_rd_flow_status", "{}"},
        {"harness_cognitive_status", "{}"},
        {"harness_kg_query", "{\"cid\":\"" + cid + "\"}"},
        {"harness_kg_gap_plan", "{}"},
        {"harness_architecture_blueprint", "{}"},
        {"harness_multihop_query", "{\"target\":\"" + cid + "\",\"token_budget\":128,\"max_hops\":3}"},
        {"harness_reasoning_query", "{\"relation_a\":\"calls\",\"relation_b\":\"includes\"}"},
        {"harness_l1_nodata", "{}"},
        {"harness_guard_sandbox", "{}"},
        {"harness_guard_fleet_bars", "{}"},
        {"harness_guard_chaos", "{}"},
        {"harness_guard_wal", "{}"},
        {"harness_guard_rss", "{}"},
        {"harness_guard_regex_kg", "{}"},
        {"harness_phase_dag_get", "{\"phase\":\"P0\"}"},
        {"harness_axiomatic_design", "{}"},
        {"harness_failure_analytics", "{}"},
        {"harness_gnn_salience", "{}"},
        {"harness_mcts_plan", "{\"simulations\":32,\"max_depth\":3}"},
    };
    for (const auto& [tool, arguments] : cases) {
        CHECK(is_inspection_tool(tool), "read tool is registered as an inspection tool: " + tool);
        const ToolExecResult r = execute_read_tool(tool, arguments, ctx);
        CHECK(r.ok, "inspection tool must execute: " + tool + " " + r.error_message);
        CHECK(!r.result_json.empty(), "inspection tool returns structured content: " + tool);
        CHECK(r.result_json.find("\"verdict\"") != std::string::npos,
              "inspection tool carries a verdict field: " + tool);
    }
    lattice.stop();
    return true;
}

bool test_remaining_nodata_tools_are_typed() {
    for (const char* tool : {"harness_model_leaderboard",
                             "harness_dispatch_to_local_harness",
                             "harness_cognitive_evolve"}) {
        const ToolDispatchResult r = dispatch_tool(tool);
        CHECK(r.outcome == ToolOutcome::NODATA, "advertised-but-unbound tool is NODATA");
        CHECK(r.error_code == -32001, "NODATA uses -32001");
        CHECK(r.message.rfind("NODATA:", 0) == 0, "NODATA message is typed");
        CHECK(r.message.size() > std::strlen("NODATA:"), "NODATA carries a reason");
    }
    return true;
}

bool test_signed_only_tools_fail_closed() {
    McpReadContext ctx{};
    OperatorKey key;
    for (const char* tool : {"harness_dispatch_to_local_harness",
                             "harness_cognitive_evolve"}) {
        const ToolExecResult unsigned_call = execute_read_tool(tool, "{}", ctx);
        CHECK(!unsigned_call.ok, "unsigned mutating call must fail");
        CHECK(unsigned_call.error_code == -32002, "unsigned mutating call is -32002");

        const ToolExecResult signed_call = execute_read_tool(tool, signed_args(tool), ctx);
        CHECK(!signed_call.ok, "signed call with no backend is still NODATA");
        CHECK(signed_call.error_code == -32001, "signed call reports typed NODATA");
        CHECK(signed_call.error_message.rfind("NODATA:", 0) == 0, "NODATA has a reason");
    }
    return true;
}

struct TestCase {
    const char* name;
    bool (*fn)();
};

} // namespace

int main() {
    const TestCase cases[] = {
        {"control_submit_rejects_unsigned_and_malformed", test_control_submit_rejects_unsigned_and_malformed},
        {"control_submit_accepts_signed_structure", test_control_submit_accepts_signed_structure},
        {"mcp_dispatch_table_is_honest", test_mcp_dispatch_table_is_honest},
        {"mcp_unimplemented_tool_is_not_success", test_mcp_unimplemented_tool_is_not_success},
        {"mcp_unknown_tool_is_method_error", test_mcp_unknown_tool_is_method_error},
        {"mcp_registry_dispatch_coverage", test_mcp_registry_dispatch_coverage},
        {"mcp_tool_names_have_one_source", test_mcp_tool_names_have_one_source},
        {"control_plan_tools_reject_unsigned", test_control_plan_tools_reject_unsigned},
        {"control_plan_tools_signed_succeed_with_receipt", test_control_plan_tools_signed_succeed_with_receipt},
        {"control_plan_cyclic_dag_rejected", test_control_plan_cyclic_dag_rejected},
        {"control_plan_enqueue_dedupes", test_control_plan_enqueue_dedupes},
        {"control_plan_classification_matches_dispatch", test_control_plan_classification_matches_dispatch},
        {"inspection_tools_execute_on_fixture", test_inspection_tools_execute_on_fixture},
        {"remaining_nodata_tools_are_typed", test_remaining_nodata_tools_are_typed},
        {"signed_only_tools_fail_closed", test_signed_only_tools_fail_closed},
    };

    for (const auto& tc : cases) {
        if (tc.fn()) {
            ++g_passed;
            std::cout << "[PASS] " << tc.name << "\n";
        } else {
            ++g_failed;
        }
    }
    std::cout << "truthfulness: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
