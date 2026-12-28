/*
 * tests/test_concept_miner_wiring.cpp - Plan 20 §5 production wiring for the
 * concept-isomorphism miner.
 *
 * Proves:
 *   - the production library seam (cyber::kg::mine_concept_proposals in
 *     src/kg/symbol_resolver.cpp) invokes the miner and observes a candidate
 *     whose digest matches a direct miner run;
 *   - >=2 corroboration is enforced (single-signal decoy suppressed, min
 *     signals <2 refused, candidate with 1 signal rejected by verify);
 *   - promoted is always 0 and the promotion audit is PASS:proposal-only;
 *   - tampered evidence / tampered candidate output is rejected (RED);
 *   - the MCP tool harness_concept_miner (v3 catalog) advertises its schema,
 *     round-trips a real corpus, rejects a tampered candidate, and returns a
 *     typed NODATA error when inputs are absent.
 */

#include "cyber/concept_miner.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/symbol_resolver.hpp"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <poll.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using cyber::kg::CandidateVerification;
using cyber::kg::ConceptCandidate;
using cyber::kg::ConceptMiningOutcome;
using cyber::kg::ConceptNode;
using cyber::kg::EvidenceRef;
using cyber::kg::MiningConfig;
using cyber::kg::MiningResult;
using cyber::kg::PromotionAudit;
using cyber::kg::PromotionState;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d - %s\n", __FILE__, __LINE__,       \
                         (msg));                                                  \
            ++g_failed;                                                           \
        } else {                                                                  \
            ++g_passed;                                                           \
        }                                                                         \
    } while (0)

std::string hex64(char fill) { return std::string(64, fill); }

ConceptNode mk_node(const std::string& id, const std::string& repo,
                    const std::string& name) {
    ConceptNode n;
    n.id = id;
    n.repo_uid = repo;
    n.name = name;
    return n;
}

struct Corpus {
    std::vector<ConceptNode> source;
    std::vector<ConceptNode> target;
};

Corpus true_plus_decoy() {
    Corpus c;
    ConceptNode s_true = mk_node("s:parse_header", "repo:alpha", "ParseHeader");
    s_true.type_signature = "fn(ptr,len)->hdr";
    s_true.edge_label_signature = "calls:parse";
    s_true.arity = 2;
    s_true.neighbors = {"s:read_bytes", "s:hash_block"};
    s_true.evidence_refs = {{"ref:spec-42", hex64('a')}};
    c.source.push_back(s_true);
    c.source.push_back(mk_node("s:read_bytes", "repo:alpha", "read_bytes"));
    c.source.push_back(mk_node("s:hash_block", "repo:alpha", "hashBlock"));
    ConceptNode s_decoy = mk_node("s:encode_chunk", "repo:alpha", "encode_chunk");
    s_decoy.type_signature = "fn(ptr,len)->u64";
    s_decoy.edge_label_signature = "calls:encode";
    s_decoy.arity = 1;
    s_decoy.neighbors = {"s:read_bytes", "s:hash_block"};
    c.source.push_back(s_decoy);

    ConceptNode t_true = mk_node("t:parse_header", "repo:beta", "parse_header");
    t_true.type_signature = "fn(ptr,len)->hdr";
    t_true.edge_label_signature = "calls:parse";
    t_true.arity = 2;
    t_true.neighbors = {"t:read_bytes", "t:hash_block"};
    t_true.evidence_refs = {{"ref:spec-42", hex64('A')}};
    c.target.push_back(t_true);
    c.target.push_back(mk_node("t:read_bytes", "repo:beta", "read_bytes"));
    c.target.push_back(mk_node("t:hash_block", "repo:beta", "hash_block"));
    ConceptNode t_decoy = mk_node("t:encode_chunk", "repo:beta", "encode_chunk");
    t_decoy.type_signature = "fn(ptr,len)->u8";
    t_decoy.edge_label_signature = "calls:emit";
    t_decoy.arity = 3;
    t_decoy.neighbors = {"t:decode_frame"};
    c.target.push_back(t_decoy);
    c.target.push_back(mk_node("t:decode_frame", "repo:beta", "decode_frame"));
    return c;
}

std::string node_json(const ConceptNode& n) {
    std::string out = "{\"id\":\"" + n.id + "\",\"repo_uid\":\"" + n.repo_uid +
                      "\",\"name\":\"" + n.name + "\"";
    if (!n.tokens.empty()) {
        out += ",\"tokens\":[";
        for (size_t i = 0; i < n.tokens.size(); ++i) {
            if (i) out += ",";
            out += "\"" + n.tokens[i] + "\"";
        }
        out += "]";
    }
    if (!n.neighbors.empty()) {
        out += ",\"neighbors\":[";
        for (size_t i = 0; i < n.neighbors.size(); ++i) {
            if (i) out += ",";
            out += "\"" + n.neighbors[i] + "\"";
        }
        out += "]";
    }
    if (!n.type_signature.empty()) {
        out += ",\"type_signature\":\"" + n.type_signature + "\"";
    }
    if (!n.edge_label_signature.empty()) {
        out += ",\"edge_label_signature\":\"" + n.edge_label_signature + "\"";
    }
    if (n.arity != 0) out += ",\"arity\":" + std::to_string(n.arity);
    if (!n.evidence_refs.empty()) {
        out += ",\"evidence_refs\":[";
        for (size_t i = 0; i < n.evidence_refs.size(); ++i) {
            if (i) out += ",";
            out += "{\"id\":\"" + n.evidence_refs[i].id + "\",\"sha256\":\"" +
                   n.evidence_refs[i].sha256 + "\"}";
        }
        out += "]";
    }
    out += "}";
    return out;
}

std::string corpus_json(const std::vector<ConceptNode>& nodes) {
    std::string out = "[";
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (i) out += ",";
        out += node_json(nodes[i]);
    }
    out += "]";
    return out;
}

void test_seam_invokes_miner_and_observes_candidate() {
    const Corpus c = true_plus_decoy();
    const ConceptMiningOutcome out =
        cyber::kg::mine_concept_proposals(c.source, c.target);
    const MiningResult direct =
        cyber::kg::mine_concept_isomorphisms(c.source, c.target);

    /* Same deterministic digest proves the production seam really invoked the
     * concept miner rather than reimplementing a weaker path. */
    CHECK(out.result.digest == direct.digest,
          "seam result digest matches direct mine_concept_isomorphisms run");
    CHECK(out.status == "OK", "seam status OK");
    CHECK(out.verdict == "OK:proposal-only", "seam verdict OK:proposal-only");
    CHECK(out.ok(), "seam outcome ok");
    CHECK(out.result.proposed == 1, "exactly the true pair is proposed");
    CHECK(out.result.promoted == 0, "miner promoted is 0");
    CHECK(out.audit.promoted == 0, "audit promoted is 0");
    CHECK(out.audit.verdict == "PASS:proposal-only", "audit verdict proposal-only");
    CHECK(out.verified_candidates == 1, "one candidate independently verified");
    CHECK(out.rejected_candidates == 0, "zero rejected candidates");

    bool saw_true = false;
    for (const auto& cand : out.result.candidates) {
        if (cand.source_id == "s:parse_header" && cand.target_id == "t:parse_header") {
            saw_true = true;
            CHECK(cand.corroborating_signals == 4, "true pair has 4 signals");
            CHECK(cand.score_ppm == 1000000u, "true pair score 1,000,000 ppm");
            CHECK(cand.state == PromotionState::Proposed, "candidate is Proposed");
            CHECK(cand.rationale == "corroborated:lexical+graph-neighborhood+type-arity+evidence",
                  "rationale names the corroborating signals");
            CHECK(cyber::kg::verify_candidate(cand).ok(), "candidate verifies OK");
        }
        CHECK(!(cand.source_id == "s:encode_chunk" && cand.target_id == "t:encode_chunk"),
              "lexical-only decoy is never proposed");
    }
    CHECK(saw_true, "seam observed the expected candidate");

    bool decoy_suppressed = false;
    for (const auto& s : out.result.suppressed) {
        if (s.source_id == "s:encode_chunk" && s.target_id == "t:encode_chunk") {
            decoy_suppressed = true;
            CHECK(s.corroborating_signals == 1, "decoy fired only lexical");
            CHECK(s.reason == "NODATA:insufficient-corroboration",
                  "decoy suppressed for insufficient corroboration");
        }
    }
    CHECK(decoy_suppressed, "lexical-only decoy appears in suppressed list");
}

void test_two_signal_rule_and_min_signals() {
    /* Single lexical signal: never proposed, audit still pass proposal-only. */
    std::vector<ConceptNode> src = {mk_node("s:encode_chunk", "repo:alpha", "encode_chunk")};
    std::vector<ConceptNode> tgt = {mk_node("t:encode_chunk", "repo:beta", "encode_chunk")};
    const ConceptMiningOutcome single = cyber::kg::mine_concept_proposals(src, tgt);
    CHECK(single.status == "OK", "single-signal corpus envelope OK");
    CHECK(single.result.candidates.empty(), "single signal is not proposed");
    CHECK(single.result.proposed == 0, "single signal proposed=0");
    CHECK(single.result.promoted == 0, "single signal promoted=0");
    CHECK(single.result.suppressed_total == 1, "single signal counted suppressed");
    CHECK(single.audit.verdict == "PASS:proposal-only",
          "single-signal audit is proposal-only");
    CHECK(single.ok(), "no proposals is a valid proposal-only outcome");

    /* Config below 2 fails closed before any evaluation. */
    {
        MiningConfig cfg;
        cfg.min_corroborating_signals = 1;
        const ConceptMiningOutcome out =
            cyber::kg::mine_concept_proposals(src, tgt, cfg);
        CHECK(out.status == "NODATA:min-signals-below-2",
              "min_signals <2 is typed NODATA");
        CHECK(out.verdict == "NODATA:min-signals-below-2",
              "min_signals <2 verdict is NODATA");
        CHECK(!out.ok(), "min_signals <2 is not ok");
        CHECK(out.audit.promoted == 0, "min_signals <2 audit promoted=0");
    }

    /* A forged candidate carrying 1 corroborating signal fails verification. */
    const Corpus c = true_plus_decoy();
    const ConceptMiningOutcome out =
        cyber::kg::mine_concept_proposals(c.source, c.target);
    CHECK(!out.result.candidates.empty(), "candidate available for tamper tests");
    if (!out.result.candidates.empty()) {
        ConceptCandidate weak = out.result.candidates[0];
        weak.corroborating_signals = 1;
        weak.signals[1].fired = false;
        const CandidateVerification v = cyber::kg::verify_candidate(weak);
        CHECK(!v.ok(), "candidate with 1 fired signal rejected");
        CHECK(v.detail == "RED:candidate-insufficient-corroboration",
              "weak candidate reason is insufficient-corroboration");
    }
}

void test_tampered_output_and_evidence_rejected() {
    const Corpus c = true_plus_decoy();
    const ConceptMiningOutcome out =
        cyber::kg::mine_concept_proposals(c.source, c.target);
    CHECK(!out.result.candidates.empty(), "candidate available for tamper checks");
    if (out.result.candidates.empty()) return;
    const ConceptCandidate good = out.result.candidates[0];
    CHECK(cyber::kg::verify_candidate(good).ok(), "baseline candidate verifies");

    {
        ConceptCandidate bad = good;
        bad.score_ppm = good.score_ppm - 1;
        const CandidateVerification v = cyber::kg::verify_candidate(bad);
        CHECK(!v.ok() && v.detail == "RED:candidate-score-mismatch",
              "tampered score_ppm rejected as RED:candidate-score-mismatch");
    }
    {
        ConceptCandidate bad = good;
        bad.evidence_sha256 = hex64('0');
        const CandidateVerification v = cyber::kg::verify_candidate(bad);
        CHECK(!v.ok() && v.detail == "RED:candidate-tampered",
              "tampered digest rejected as RED:candidate-tampered");
    }
    {
        ConceptCandidate bad = good;
        bad.state = PromotionState::Promoted;
        const CandidateVerification v = cyber::kg::verify_candidate(bad);
        CHECK(!v.ok() && v.detail == "RED:candidate-promoted",
              "promoted candidate rejected as RED:candidate-promoted");
    }
    {
        ConceptCandidate bad = good;
        bad.rationale = "corroborated:lexical";
        const CandidateVerification v = cyber::kg::verify_candidate(bad);
        CHECK(!v.ok() && v.detail == "RED:candidate-tampered",
              "tampered rationale rejected");
    }

    /* Conflicting SHA-256 for the same evidence ref id is tampered evidence. */
    Corpus t = true_plus_decoy();
    t.target[0].evidence_refs = {{"ref:spec-42", hex64('b')}};
    const ConceptMiningOutcome tampered =
        cyber::kg::mine_concept_proposals(t.source, t.target);
    CHECK(tampered.status == "RED:evidence-tamper",
          "conflicting evidence digest fails closed RED:evidence-tamper");
    CHECK(!tampered.ok(), "tampered evidence outcome is not ok");
    CHECK(tampered.result.rejected_tampered == 1,
          "tampered pair counted rejected");
    CHECK(tampered.result.promoted == 0, "tampered evidence promoted=0");
    CHECK(tampered.audit.promoted == 0, "tampered evidence audit promoted=0");
}

/* --------------------------------------------------------------- MCP I/O --- */

struct Child {
    pid_t pid = -1;
    int to_child = -1;
    int from_child = -1;
    std::string pending;

    ~Child() {
        if (to_child >= 0) ::close(to_child);
        if (from_child >= 0) ::close(from_child);
        if (pid > 0) {
            ::kill(pid, SIGKILL);
            int status = 0;
            ::waitpid(pid, &status, 0);
        }
    }
};

/* Resolve the MCP server deterministically, failing closed with a typed NODATA
 * reason when no executable is reachable:
 *   1. $CYBER_MCP_BIN (explicit override, used verbatim and never silently
 *      replaced by a discovered binary if it is missing/non-executable);
 *   2. $CYBER_BIN_DIR/cyber-mcp (explicit build directory);
 *   3. cyber-mcp sibling of this test executable (/proc/self/exe);
 *   4. <CYBER_HARNESS_ROOT|repo root|./build>/cyber-mcp and <cwd>/build/cyber-mcp.
 * A candidate only counts when it is an executable regular file. */
std::string find_mcp_bin(std::string* nodata_reason = nullptr) {
    auto fail = [&](const std::string& reason) -> std::string {
        if (nodata_reason != nullptr) *nodata_reason = reason;
        return {};
    };
    auto executable = [](const std::filesystem::path& p) -> bool {
        std::error_code ec;
        if (p.empty() || !std::filesystem::is_regular_file(p, ec) || ec) return false;
        return ::access(p.c_str(), X_OK) == 0;
    };

    if (const char* env = std::getenv("CYBER_MCP_BIN"); env != nullptr && env[0] != '\0') {
        if (executable(env)) return env;
        return fail(std::string("NODATA:binary-not-executable:cyber-mcp:CYBER_MCP_BIN=") + env);
    }
    if (const char* bin_dir = std::getenv("CYBER_BIN_DIR");
        bin_dir != nullptr && bin_dir[0] != '\0') {
        const std::filesystem::path candidate =
            std::filesystem::path(bin_dir) / "cyber-mcp";
        if (executable(candidate)) return candidate.string();
        return fail(std::string("NODATA:binary-missing:cyber-mcp:CYBER_BIN_DIR=") + bin_dir);
    }

    std::error_code ec;
    const std::filesystem::path self = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec && !self.empty()) {
        const std::filesystem::path sibling = self.parent_path() / "cyber-mcp";
        if (executable(sibling)) return sibling.string();
    }

    auto try_root = [&](const std::filesystem::path& root) -> std::string {
        if (root.empty()) return {};
        const std::filesystem::path candidate = root / "build" / "cyber-mcp";
        if (executable(candidate)) return candidate.string();
        return {};
    };
    if (const char* root_env = std::getenv("CYBER_HARNESS_ROOT");
        root_env != nullptr && root_env[0] != '\0') {
        if (std::string hit = try_root(root_env); !hit.empty()) return hit;
    }
    {
        std::error_code cwd_ec;
        const std::filesystem::path cwd = std::filesystem::current_path(cwd_ec);
        if (!cwd_ec) {
            if (std::string hit = try_root(cwd); !hit.empty()) return hit;
        }
    }
    return fail("NODATA:binary-missing:cyber-mcp:no-CYBER_MCP_BIN-CYBER_BIN_DIR-sibling-or-build/cyber-mcp");
}

bool spawn_mcp(const std::string& bin, const std::string& repo_root, Child& child) {
    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    if (::pipe(in_pipe) != 0 || ::pipe(out_pipe) != 0) return false;
    const pid_t pid = ::fork();
    if (pid < 0) return false;
    if (pid == 0) {
        ::dup2(in_pipe[0], STDIN_FILENO);
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::close(in_pipe[0]);
        ::close(in_pipe[1]);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        const std::string scratch = repo_root + "/..";
        ::setenv("CYBER_MCP_CLIENT_ROOT", (scratch + "/clients").c_str(), 1);
        ::setenv("CYBER_MCP_RING_PATH", "/tmp/opencode/r38/absent.shm", 1);
        ::setenv("CYBER_MCP_DAEMON_DB", "/tmp/opencode/r38/absent.db", 1);
        ::setenv("CYBER_MCP_FLEET_DB", "/tmp/opencode/r38/absent_fleet.db", 1);
        ::execl(bin.c_str(), bin.c_str(), "--repo", repo_root.c_str(),
                static_cast<char*>(nullptr));
        ::_exit(127);
    }
    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    child.pid = pid;
    child.to_child = in_pipe[1];
    child.from_child = out_pipe[0];
    return true;
}

bool send_line(Child& child, const std::string& line) {
    const std::string data = line + "\n";
    size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(child.to_child, data.data() + off, data.size() - off);
        if (n <= 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

bool read_line(Child& child, std::string& line, int timeout_ms) {
    for (;;) {
        const size_t nl = child.pending.find('\n');
        if (nl != std::string::npos) {
            line = child.pending.substr(0, nl);
            child.pending.erase(0, nl + 1);
            return true;
        }
        struct pollfd pfd {};
        pfd.fd = child.from_child;
        pfd.events = POLLIN;
        const int rc = ::poll(&pfd, 1, timeout_ms);
        if (rc <= 0) return false;
        char buf[8192];
        const ssize_t n = ::read(child.from_child, buf, sizeof(buf));
        if (n <= 0) return false;
        child.pending.append(buf, static_cast<size_t>(n));
    }
}

std::string escape_json_string(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 32);
    for (const char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string call_request(const std::string& id, const std::string& args_json) {
    return "{\"jsonrpc\":\"2.0\",\"id\":\"" + id + "\",\"method\":\"tools/call\","
           "\"params\":{\"name\":\"harness_concept_miner\",\"arguments\":" + args_json + "}}";
}

void test_mcp_round_trip() {
    std::string nodata;
    const std::string bin = find_mcp_bin(&nodata);
    if (bin.empty()) {
        std::fprintf(stderr, "%s\n",
                     nodata.empty() ? "NODATA:cyber-mcp-binary-not-provided"
                                    : nodata.c_str());
        ++g_failed;
        return;
    }
    const char* root_env = std::getenv("CYBER_HARNESS_ROOT");
    const std::filesystem::path root = (root_env && root_env[0]) ? root_env : ".";
    const std::filesystem::path base =
        std::filesystem::path("/tmp/opencode/r38/mcp_test_" + std::to_string(::getpid()));
    const std::filesystem::path repo = base / "repo";
    std::error_code ec;
    std::filesystem::create_directories(repo / "config", ec);
    std::filesystem::copy_file(root / "config" / "mcp_tools.v3.json",
                               repo / "config" / "mcp_tools.v3.json",
                               std::filesystem::copy_options::overwrite_existing, ec);
    CHECK(!ec, "scratch repo has config/mcp_tools.v3.json");

    Child child;
    CHECK(spawn_mcp(bin, repo.string(), child), "cyber-mcp starts");
    if (child.pid <= 0) return;

    auto rpc = [&](const std::string& request, cyber::json::Value& response) -> bool {
        if (!send_line(child, request)) return false;
        std::string line;
        if (!read_line(child, line, 15000)) return false;
        const cyber::json::ParseResult parsed = cyber::json::parse(line, 64);
        if (!parsed.ok) return false;
        response = parsed.value;
        return true;
    };

    cyber::json::Value resp;
    CHECK(rpc("{\"jsonrpc\":\"2.0\",\"id\":\"init\",\"method\":\"initialize\","
              "\"params\":{\"protocolVersion\":\"2025-11-25\","
              "\"clientInfo\":{\"name\":\"concept-wiring-probe\"}}}",
              resp),
          "initialize round-trips");

    CHECK(rpc("{\"jsonrpc\":\"2.0\",\"id\":\"list\",\"method\":\"tools/list\","
              "\"params\":{}}",
              resp),
          "tools/list round-trips");
    const cyber::json::Value* result = resp.find("result");
    const cyber::json::Value* tools = result ? result->find("tools") : nullptr;
    CHECK(tools != nullptr && tools->kind == cyber::json::Value::Kind::Array,
          "tools/list has tools array");
    bool advertised = false;
    if (tools != nullptr) {
        for (const auto& tool : tools->items) {
            std::string name;
            if (!cyber::json::read_string(tool, "name", &name)) continue;
            if (name != "harness_concept_miner") continue;
            advertised = true;
            std::string state;
            CHECK(cyber::json::read_string(tool, "state", &state) &&
                      state == "implemented",
                  "harness_concept_miner advertised as implemented");
            const cyber::json::Value* schema = tool.find("inputSchema");
            CHECK(schema != nullptr &&
                      schema->find("additionalProperties") != nullptr &&
                      schema->find("additionalProperties")->boolean == false,
                  "harness_concept_miner has closed inputSchema");
            const cyber::json::Value* props = schema ? schema->find("properties") : nullptr;
            CHECK(props != nullptr && props->find("source_nodes_json") != nullptr &&
                      props->find("target_nodes_json") != nullptr &&
                      props->find("min_signals") != nullptr &&
                      props->find("candidate_json") != nullptr,
                  "harness_concept_miner schema declares miner arguments");
        }
    }
    CHECK(advertised, "harness_concept_miner is advertised through v3 catalog");

    /* Absent inputs: typed NODATA error, never a fabricated result. */
    CHECK(rpc(call_request("absent", "{}"), resp), "empty arguments round-trip");
    const cyber::json::Value* err = resp.find("error");
    CHECK(err != nullptr, "absent inputs produce a JSON-RPC error");
    if (err != nullptr) {
        std::string msg;
        CHECK(cyber::json::read_string(*err, "message", &msg) &&
                  msg.rfind("NODATA:", 0) == 0,
              "absent inputs return typed NODATA message");
        std::int64_t code = 0;
        CHECK(cyber::json::read_int64(*err, "code", &code) && code == -32001,
              "absent inputs error code is -32001");
    }

    const Corpus c = true_plus_decoy();
    const std::string src = corpus_json(c.source);
    const std::string tgt = corpus_json(c.target);
    const std::string args =
        "{\"action\":\"mine\",\"source_nodes_json\":\"" + escape_json_string(src) +
        "\",\"target_nodes_json\":\"" + escape_json_string(tgt) + "\"}";
    CHECK(rpc(call_request("mine", args), resp), "mine call round-trips");
    const cyber::json::Value* mres = resp.find("result");
    const cyber::json::Value* sc = mres ? mres->find("structuredContent") : nullptr;
    CHECK(sc != nullptr, "mine call returned structuredContent");
    if (sc != nullptr) {
        std::string verdict;
        CHECK(cyber::json::read_string(*sc, "verdict", &verdict) &&
                  verdict == "OK:proposal-only",
              "MCP mine verdict OK:proposal-only");
        std::uint64_t promoted = 99;
        CHECK(cyber::json::read_uint64(*sc, "promoted", &promoted) && promoted == 0,
              "MCP mine promoted=0");
        std::uint64_t proposed = 0;
        CHECK(cyber::json::read_uint64(*sc, "proposed", &proposed) && proposed == 1,
              "MCP mine proposed=1");
        std::string audit_verdict;
        std::string audit_row;
        CHECK(cyber::json::read_string(*sc, "audit_verdict", &audit_verdict) &&
                  audit_verdict == "PASS:proposal-only",
              "MCP mine audit_verdict PASS:proposal-only");
        CHECK(cyber::json::read_string(*sc, "audit_row", &audit_row) &&
                  audit_row.find("promoted=0") != std::string::npos,
              "MCP mine audit_row records promoted=0");
        const cyber::json::Value* cands = sc->find("candidates");
        CHECK(cands != nullptr && cands->kind == cyber::json::Value::Kind::Array &&
                  cands->items.size() == 1,
              "MCP mine returns one candidate");
        if (cands != nullptr && cands->items.size() == 1) {
            std::string candidate_json;
            CHECK(cyber::json::serialize(cands->items[0], &candidate_json),
                  "candidate serializes for verify call");
            const std::string verify_args =
                "{\"action\":\"verify\",\"candidate_json\":\"" +
                escape_json_string(candidate_json) + "\"}";
            CHECK(rpc(call_request("verify", verify_args), resp),
                  "verify call round-trips");
            const cyber::json::Value* vres = resp.find("result");
            const cyber::json::Value* vsc =
                vres ? vres->find("structuredContent") : nullptr;
            CHECK(vsc != nullptr, "verify call returned structuredContent");
            if (vsc != nullptr) {
                std::string vv;
                CHECK(cyber::json::read_string(*vsc, "verdict", &vv) && vv == "OK",
                      "genuine candidate verifies OK over MCP");
            }

            /* Tamper score_ppm (1,000,000 -> 999,999) and expect RED. */
            std::string tampered = candidate_json;
            const std::string needle = "\"score_ppm\":1000000";
            const size_t pos = tampered.find(needle);
            CHECK(pos != std::string::npos, "candidate JSON carries score_ppm");
            if (pos != std::string::npos) {
                tampered.replace(pos, needle.size(), "\"score_ppm\":999999");
                const std::string tamper_args =
                    "{\"action\":\"verify\",\"candidate_json\":\"" +
                    escape_json_string(tampered) + "\"}";
                CHECK(rpc(call_request("verify-tampered", tamper_args), resp),
                      "tampered verify call round-trips");
                const cyber::json::Value* tres = resp.find("result");
                const cyber::json::Value* tsc =
                    tres ? tres->find("structuredContent") : nullptr;
                CHECK(tsc != nullptr, "tampered verify returned structuredContent");
                if (tsc != nullptr) {
                    std::string tv;
                    CHECK(cyber::json::read_string(*tsc, "verdict", &tv) &&
                              tv == "RED:candidate-score-mismatch",
                          "tampered candidate rejected as RED:candidate-score-mismatch");
                    bool ok = true;
                    CHECK(cyber::json::read_bool(*tsc, "ok", &ok) && !ok,
                          "tampered candidate ok=false");
                }
            }
        }
    }

    /* min_signals below 2 over MCP is typed NODATA. */
    const std::string low_args =
        "{\"action\":\"mine\",\"source_nodes_json\":\"" + escape_json_string(src) +
        "\",\"target_nodes_json\":\"" + escape_json_string(tgt) +
        "\",\"min_signals\":1}";
    CHECK(rpc(call_request("low-signals", low_args), resp), "min_signals call round-trips");
    const cyber::json::Value* lerr = resp.find("error");
    CHECK(lerr != nullptr, "min_signals=1 is refused");
    if (lerr != nullptr) {
        std::string msg;
        CHECK(cyber::json::read_string(*lerr, "message", &msg) &&
                  msg == "NODATA:min-signals-below-2",
              "min_signals=1 returns NODATA:min-signals-below-2");
    }

    /* Conflicting evidence digest over MCP returns RED:evidence-tamper. */
    Corpus t = true_plus_decoy();
    t.target[0].evidence_refs = {{"ref:spec-42", hex64('b')}};
    const std::string tampered_args =
        "{\"action\":\"mine\",\"source_nodes_json\":\"" +
        escape_json_string(corpus_json(t.source)) + "\",\"target_nodes_json\":\"" +
        escape_json_string(corpus_json(t.target)) + "\"}";
    CHECK(rpc(call_request("tampered-evidence", tampered_args), resp),
          "tampered evidence call round-trips");
    const cyber::json::Value* emres = resp.find("result");
    const cyber::json::Value* esc =
        emres ? emres->find("structuredContent") : nullptr;
    CHECK(esc != nullptr, "tampered evidence returned structuredContent");
    if (esc != nullptr) {
        std::string ev;
        CHECK(cyber::json::read_string(*esc, "verdict", &ev) &&
                  ev == "RED:evidence-tamper",
              "MCP tampered evidence verdict RED:evidence-tamper");
        std::uint64_t promoted = 1;
        CHECK(cyber::json::read_uint64(*esc, "promoted", &promoted) && promoted == 0,
              "MCP tampered evidence promoted=0");
    }
}

} // namespace

int main() {
    test_seam_invokes_miner_and_observes_candidate();
    test_two_signal_rule_and_min_signals();
    test_tampered_output_and_evidence_rejected();
    test_mcp_round_trip();

    if (g_failed == 0) {
        std::printf("PASS test_concept_miner_wiring (%d checks)\n", g_passed);
        return 0;
    }
    std::fprintf(stderr, "FAIL test_concept_miner_wiring: %d failed, %d passed\n",
                 g_failed, g_passed);
    return 1;
}
