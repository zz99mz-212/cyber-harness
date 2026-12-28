#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"
#include "cyber/fortress.hpp"
#include "cyber/kg.hpp"
#include "cyber/live_kg.hpp"
#include "cyber/multihop_synthesis.hpp"
#include "cyber/storage.hpp"

#include "rss_budget.hpp"
#include "scratch_root.hpp"

#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;

#define CHECK(cond, msg)                                                                       \
    do {                                                                                       \
        if (!(cond)) {                                                                         \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " -> " << (msg) << "\n"; \
            ++g_tests_failed;                                                                  \
            return false;                                                                      \
        }                                                                                      \
    } while (0)

/* Single-argument form: the condition text is the failure message. */
#define CHECK1(cond) CHECK((cond), #cond)

void write_text_file(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
    ofs.flush();
}

bool test_cw_regex_in_kg_wave_c1() {
    std::vector<fs::path> files = {
        "include/cyber/kg.hpp",
        "include/cyber/live_kg.hpp",
        "src/kg/ast_ingestor.cpp",
        "src/kg/hyper_kg.cpp",
        "src/kg/live_lattice.cpp"
    };
    const std::string tok_inc = std::string("<reg") + "ex>";
    const std::string tok_std = std::string("std::reg") + "ex";

    for (const auto& p : files) {
        std::ifstream ifs(p);
        CHECK(ifs.good(), "Failed to open " + p.string());
        std::ostringstream oss;
        oss << ifs.rdbuf();
        std::string content = oss.str();
        CHECK(content.find(tok_inc) == std::string::npos, "CW_REGEX_IN_KG include violation in " + p.string());
        CHECK(content.find(tok_std) == std::string::npos, "CW_REGEX_IN_KG std violation in " + p.string());
    }
    return true;
}

/* The live lattice's startup memory guard bounds GROWTH above the pre-start
 * RSS baseline. Product default is baseline + 192 MiB; an explicit
 * CYBER_LATTICE_REPLAY_MAX_MIB value is an absolute process-RSS cap used to
 * force refusal deterministically. Under a sanitizer the guard would measure
 * the shadow mapping instead of the graph: measured on this host, same
 * fixture, native rss at the guard 10,616 KiB; ASan current-build startup child
 * measured 805,100 / 806,268 KiB (786.2 MiB, ~775.8 MiB delta) vs older
 * 556,948 KiB. A finite 1024 MiB allowance gives a 1216 MiB ASan ceiling with
 * headroom for load/redzone variation while the 1 MiB negative control still
 * trips. Native keeps the product default untouched - the environment is only
 * overridden when an allowance applies. TSan is calibrated in the same lane
 * (0 = not measured, native default applies). */
const test_support::RssBudget kLatticeStartRssBudget{192 * test_support::kMib,
                                                     1024 * test_support::kMib,
                                                     0,
                                                     "live-kg startup RSS"};

/* Sets CYBER_LATTICE_REPLAY_MAX_MIB / CYBER_LATTICE_SYNC_MAX_MIB for the scope
 * and restores the previous values afterwards, so the calibration never leaks
 * into another test in this binary. */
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

/* Child mode for the >192 MiB baseline daemon-start test. Runs in an exec'd
 * child so the ballast cannot poison the parent's RSS high-water mark. */
int live_kg_child_scenario() {
    const char* repo_raw = std::getenv("CYBER_LIVE_KG_CHILD_REPO");
    if (repo_raw == nullptr) return 2;
    const std::string repo = repo_raw;
    const fs::path scratch = fs::path(repo).parent_path();
    /* Exercise the product default: baseline + 192 MiB growth allowance. */
    ::unsetenv("CYBER_LATTICE_REPLAY_MAX_MIB");
    ::unsetenv("CYBER_LATTICE_SYNC_MAX_MIB");
    std::vector<char> ballast;
    const double rss_mib = cyber::core::get_process_rss_mib();
    if (rss_mib <= 192.0) {
        const size_t need = static_cast<size_t>((200.0 - rss_mib) * 1024.0 * 1024.0) +
                            4u * 1024u * 1024u;
        ballast.assign(need, 1);
    }
    if (cyber::core::get_process_rss_mib() <= 192.0) return 3;
    cyber::kg::SemanticLatticeDaemon daemon(repo, "high_baseline",
                                            (scratch / "high.pcsr").string());
    if (!daemon.start()) return 4;
    if (!daemon.is_running()) return 5;
    /* Eager default start must also have indexed the tiny fixture (the old
     * absolute sync guard would have refused at this baseline). */
    if (daemon.graph_epoch() == 0) return 6;
    daemon.stop();
    return 0;
}

bool test_live_inotify_lattice_daemon_and_registry() {
    using namespace cyber::kg;

    const test_support::ScratchRoot scratch;
    const fs::path tmp_root = scratch / "repo";
    const fs::path pcsr_file = scratch / "live_graph.pcsr";
    std::error_code ec;
    fs::create_directories(tmp_root / "src", ec);

    write_text_file(tmp_root / "src/alpha.cpp",
                    "namespace engine {\n"
                    "int compute_base(int x) { return x + 1; }\n"
                    "int old_helper(int x) { return compute_base(x); }\n"
                    "}\n");
    write_text_file(tmp_root / "src/beta.cpp",
                    "namespace engine {\n"
                    "int beta_worker(int v) { return v * 2; }\n"
                    "}\n");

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
    /* Negative control (cut-wire): a tiny explicit absolute limit must refuse
     * to start deterministically at any baseline, so the guard cannot be
     * silently disabled. Restore the previous environment before the real
     * daemon so native keeps the default baseline-relative allowance. */
    {
        const fs::path ctl_root = scratch / "ctl_repo";
        fs::create_directories(ctl_root / "src", ec);
        write_text_file(ctl_root / "src/ctl.cpp", "int ctl_probe() { return 1; }\n");
        SemanticLatticeDaemon probe(ctl_root.string(), "tmp_live_repo_ctl",
                                    (scratch / "ctl.pcsr").string());
        LatticeMemoryEnv::set_limit(1);
        const bool probe_started = probe.start();
        if (use_sanitizer_ceiling) LatticeMemoryEnv::set_limit(effective_limit_mib);
        else mem_env.restore();
        CHECK(!probe_started, "the startup memory guard still refuses a 1 MiB absolute limit");
        CHECK(!probe.is_running(), "a refused daemon is not running");
    }
    SemanticLatticeDaemon daemon(tmp_root.string(), "tmp_live_repo", pcsr_file.string());
    CHECK(daemon.start(), "SemanticLatticeDaemon failed to start");
    CHECK(daemon.is_running(), "Daemon should report running");
    CHECK(daemon.watch_count() >= 2, "Expected recursive inotify watches on root + src/");
    CHECK(daemon.tracked_file_count() == 2, "Expected 2 tracked files after initial scan");
    CHECK(daemon.graph_epoch() >= 1, "Initial graph_epoch must be >= 1");
    CHECK(daemon.stale_node_count() == 0, "Expected 0 stale nodes after initial scan");
    CHECK(daemon.find_by_qname("engine::compute_base").has_value(), "compute_base missing");
    CHECK(daemon.find_by_qname("engine::old_helper").has_value(), "old_helper missing");
    CHECK(daemon.find_by_qname("engine::beta_worker").has_value(), "beta_worker missing");

    auto gnn0 = daemon.latest_gnn_output();
    CHECK(!gnn0.heads.empty(), "MetaGNN heads should be populated on startup");

    // Register in process-wide LiveKgRegistry
    auto& reg = LiveKgRegistry::global();
    reg.register_daemon("tmp_live_repo", &daemon, true);
    CHECK(reg.get("tmp_live_repo") == &daemon, "Registry lookup failed");
    CHECK(reg.default_daemon() == &daemon, "Registry default daemon mismatch");
    auto root_id = daemon.find_by_qname("engine::compute_base").value();
    auto live_br = reg.blast_radius_live("tmp_live_repo", root_id, 3);
    CHECK(live_br.has_value() && !live_br->impacted_nodes.empty(), "Live blast radius failed");
    auto lod = reg.project_lod_live("tmp_live_repo");
    CHECK(lod.size() == daemon.live_node_count(), "LOD point count should match live nodes");

    // 1. Live edit on disk: add a new function and remove old_helper -> verify inotify auto-updates!
    uint64_t epoch_before_edit = daemon.graph_epoch();
    write_text_file(tmp_root / "src/alpha.cpp",
                    "namespace engine {\n"
                    "int compute_base(int x) { return x + 2; }\n"
                    "int compute_delta_flux(int x) { return compute_base(x) + beta_worker(x); }\n"
                    "}\n");
    CHECK(daemon.wait_for_epoch(epoch_before_edit + 1, 2000), "inotify did not trigger epoch bump on file edit");
    CHECK(daemon.find_by_qname("engine::compute_delta_flux").has_value(), "New function not auto-ingested");
    CHECK(!daemon.find_by_qname("engine::old_helper").has_value(), "Removed function should be tombstoned");
    CHECK(daemon.stale_node_count() == 0, "Expected 0 stale nodes after live edit");

    auto gnn1 = daemon.latest_gnn_output();
    CHECK(gnn1.heads.size() > gnn0.heads.size(), "MetaGNN should rescore newly added nodes");

    // 2. Live file deletion on disk -> verify inotify auto-tombstones all nodes of beta.cpp!
    uint64_t epoch_before_del = daemon.graph_epoch();
    fs::remove(tmp_root / "src/beta.cpp", ec);
    CHECK(daemon.wait_for_epoch(epoch_before_del + 1, 2000), "inotify did not trigger epoch bump on file delete");
    CHECK(!daemon.find_by_qname("engine::beta_worker").has_value(), "Deleted file symbol must be tombstoned");
    CHECK(daemon.tracked_file_count() == 1, "Expected 1 tracked file after deletion");
    CHECK(daemon.stale_node_count() == 0, "Expected 0 stale nodes after deletion");
    CHECK(fs::exists(pcsr_file), "PCSR mmap file should be materialized on disk");

    reg.unregister_daemon("tmp_live_repo");
    daemon.stop();
    CHECK(!daemon.is_running(), "Daemon should report stopped");
    return true;
}

/* A daemon already carrying a ~200 MiB baseline (above the old absolute
 * 192 MiB replay ceiling) must start with an empty/missing journal under the
 * default baseline-relative growth allowance. Run in a fresh exec'd child so
 * the ballast allocation cannot raise the parent's RSS high-water mark. */
bool test_lattice_start_above_legacy_192mib_baseline() {
    const test_support::ScratchRoot scratch;
    const fs::path repo = scratch / "repo";
    std::error_code ec;
    fs::create_directories(repo / "src", ec);
    fs::create_directories(repo / ".cyber", ec);
    write_text_file(repo / "src" / "alpha.cpp",
                    "namespace highbase { int alpha(int x) { return x + 1; } }\n");
    /* Exact observed case: a zero-byte journal at a baseline above 192 MiB. */
    {
        std::ofstream out(repo / ".cyber" / "lattice_journal.log",
                          std::ios::binary | std::ios::trunc);
    }
    ::setenv("CYBER_LIVE_KG_CHILD_REPO", repo.c_str(), 1);
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::execl("/proc/self/exe", "test_live_kg_cognitive", static_cast<char*>(nullptr));
        ::_exit(127);
    }
    ::unsetenv("CYBER_LIVE_KG_CHILD_REPO");
    CHECK(pid > 0, "high-baseline child forked");
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid, "high-baseline child reaped");
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "daemon at >192 MiB baseline starts with an empty journal");
    return true;
}

bool test_kg_defect_visibility_bus_and_v37_guard() {
    using namespace cyber::kg;
    using namespace cyber::fortress;

    HyperKG kg;
    AstIngestor ing;
    auto pr = ing.parse_file("bus_repo", "src/kernel.cpp",
                             "int critical_kernel(int n) { return n * 3; }\n");
    kg.ingest_parse_result(pr);
    auto tid_opt = kg.find_by_qname("critical_kernel");
    CHECK(tid_opt.has_value(), "critical_kernel node missing");
    uint32_t tid = *tid_opt;

    std::unordered_map<uint32_t, double> risk_scores;
    KGDefectVisibilityBus bus;

    Finding block_finding;
    block_finding.engine      = EngineId::E12_HARNESS_KG_INTEGRITY;
    block_finding.vector_code = "V37";
    block_finding.verdict     = Verdict::BLOCK;
    block_finding.root_cause  = RootCause::MODEL_SABOTAGE;
    block_finding.evidence    = "Attempted zero-clamping of risk_score";

    auto r1 = bus.publish_finding(kg, risk_scores, block_finding, "critical_kernel", "src/kernel.cpp");
    CHECK(r1.alert_node_id != UINT32_MAX, "sabotage_alert node not created");
    CHECK(kg.node(r1.alert_node_id).kind == "sabotage_alert", "Node kind must be sabotage_alert");
    CHECK(r1.target_node_id == tid, "Target node mismatch");
    CHECK(r1.edge_added, "defect_visibility/blocks_patch edge not added");
    CHECK(r1.new_risk >= 0.95, "BLOCK finding must raise risk_score >= 0.95");

    bool found_blocks_edge = false;
    for (const auto& e : kg.edges()) {
        if (e.src == r1.alert_node_id && e.dst == tid && e.relation_name == "defect_visibility/blocks_patch") {
            found_blocks_edge = true;
            break;
        }
    }
    CHECK(found_blocks_edge, "Expected defect_visibility/blocks_patch edge in HyperKG");
    CHECK(!kg.get_antibodies_for_cid(kg.node(tid).cid).empty(), "BLOCK finding should record crash antibody");

    // Anti-V37 zero-clamping check: subsequent ACCEPT (0.0) or WARN (0.50) must NOT lower risk_score!
    Finding accept_finding;
    accept_finding.vector_code = "V0";
    accept_finding.verdict     = Verdict::ACCEPT;
    accept_finding.root_cause  = RootCause::NONE;
    accept_finding.evidence    = "Clean pass";
    auto r2 = bus.publish_finding(kg, risk_scores, accept_finding, "critical_kernel", "src/kernel.cpp");
    CHECK(r2.new_risk == r1.new_risk, "V37 VIOLATION: risk_score was clamped down by ACCEPT finding!");
    CHECK(risk_scores[tid] == r1.new_risk, "risk_scores map must preserve monotonic max");

    return true;
}

bool test_relationship_synthesizer_simhash_lsh() {
    using namespace cyber::kg;
    using namespace cyber::cognitive;

    HyperKG kg;
    KgNode n0, n1, n2;
    n0.kind = "function"; n0.name = "matrix_multiply_avx2"; n0.qname = "math::matrix_multiply_avx2";
    n0.path = "src/math_avx2.cpp"; n0.wl_hash = 0x1122334455667788ULL;
    n1.kind = "function"; n1.name = "matrix_multiply_scalar"; n1.qname = "math::matrix_multiply_scalar";
    n1.path = "src/math_scalar.cpp"; n1.wl_hash = 0x1122334455667788ULL;
    n2.kind = "sql_table"; n2.name = "audit_logs"; n2.qname = "sql::table::audit_logs";
    n2.path = "schema/audit.sql"; n2.wl_hash = 0xFFEEDDCCBBAA9988ULL;

    uint32_t id0 = kg.add_node(n0);
    uint32_t id1 = kg.add_node(n1);
    uint32_t id2 = kg.add_node(n2);

    std::vector<std::array<int32_t, kLatentDim>> emb(3);
    emb[id0].fill(0); emb[id1].fill(0); emb[id2].fill(0);
    for (uint32_t d = 0; d < 8; ++d) {
        emb[id0][d] = 32768;
        emb[id1][d] = 32000; // High cosine affinity (~0.999)
    }
    for (uint32_t d = 8; d < 16; ++d) {
        emb[id2][d] = 32768; // Orthogonal to id0/id1 (cosine = 0)
    }

    RelationshipSynthesizer synth;
    auto rep = synth.synthesize(kg, emb, RelationshipSynthesizer::AFFINITY_FLOOR_Q16);
    CHECK(rep.nodes_indexed == 3, "Expected 3 nodes indexed");
    CHECK(rep.edges_emitted >= 1, "Expected at least 1 gnn_proposed_edge emitted");

    bool found_01 = false;
    bool found_orth = false;
    for (const auto& pe : rep.proposed_edges) {
        CHECK(pe.cosine_q16 >= RelationshipSynthesizer::AFFINITY_FLOOR_Q16, "Emitted edge below AFFINITY_FLOOR_Q16");
        if ((pe.src_id == id0 && pe.dst_id == id1) || (pe.src_id == id1 && pe.dst_id == id0)) {
            found_01 = true;
        }
        if (pe.src_id == id2 || pe.dst_id == id2) {
            found_orth = true;
        }
    }
    CHECK(found_01, "Expected gnn_proposed_edge between high-affinity pair (id0, id1)");
    CHECK(!found_orth, "Orthogonal node id2 must not receive gnn_proposed_edge");

    bool edge_in_kg = false;
    for (const auto& e : kg.edges()) {
        if (e.relation_name == "gnn_proposed_edge") {
            edge_in_kg = true;
            break;
        }
    }
    CHECK(edge_in_kg, "gnn_proposed_edge must be written into HyperKG");
    return true;
}

bool test_lsp_session_pool_framing_and_nodata() {
    using namespace cyber::kg;

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    /* The pool installs RLIMIT_AS around posix_spawn; the limit is
     * process-wide, and a sanitizer's shadow reservation is far larger than the
     * 1 GiB child cap, so the sanitizer runtime's own allocations fail while it
     * is installed. The cap's enforcement probes live in
     * tests/test_workspace_6lang.cpp (which types the same incompatibility as
     * NODATA); here the backstop is disabled exactly as the product documents
     * (CYBER_LSP_RLIMIT_AS_MIB=0). None of this test's assertions read the AS
     * limit - they check framing, the typed NODATA and the stdio round-trip. */
    struct RlimitAsOff {
        bool had = false;
        std::string prev;
        RlimitAsOff() {
            if (const char* p = std::getenv("CYBER_LSP_RLIMIT_AS_MIB")) {
                had = true;
                prev = p;
            }
            ::setenv("CYBER_LSP_RLIMIT_AS_MIB", "0", 1);
        }
        ~RlimitAsOff() {
            if (had) ::setenv("CYBER_LSP_RLIMIT_AS_MIB", prev.c_str(), 1);
            else ::unsetenv("CYBER_LSP_RLIMIT_AS_MIB");
        }
    } rlimit_as_off;
    std::cout << "NODATA:rlimit-as-incompatible-with-sanitizer\n";
#endif

    // 1. Pure Content-Length JSON-RPC 2.0 framing round-trip
    std::string payload1 = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"capabilities\":{}}}";
    std::string payload2 = "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":[]}";
    std::string wire = LspSessionPool::encode_frame(payload1) + LspSessionPool::encode_frame(payload2);

    std::string out1, out2;
    CHECK(LspSessionPool::decode_frame(wire, out1) && out1 == payload1, "Frame 1 decode mismatch");
    CHECK(LspSessionPool::decode_frame(wire, out2) && out2 == payload2, "Frame 2 decode mismatch");
    CHECK(wire.empty(), "Wire buffer should be completely drained");

    // 2. Graceful typed NODATA:lsp-binary-unavailable when binary absent
    LspSessionPool pool;
    pool.set_binary_override(SourceLanguage::Rust, "nonexistent_lsp_server_binary_xyz_999");
    auto nodata = pool.initialize(SourceLanguage::Rust, "file:///tmp");
    CHECK(nodata.status == LspStatus::NoDataBinaryUnavailable, "Expected NoDataBinaryUnavailable status");
    CHECK(nodata.status_tag == "NODATA:lsp-binary-unavailable", "Expected exact NODATA:lsp-binary-unavailable tag");

    // 3. Live stdio JSON-RPC 2.0 round-trip with a minimal Python stdio LSP mock
    fs::path mock_lsp = "build/tmp_live_kg/mock_lsp.py";
    write_text_file(
        mock_lsp,
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "def read_msg():\n"
        "    length = 0\n"
        "    while True:\n"
        "        line = sys.stdin.buffer.readline()\n"
        "        if not line: return None\n"
        "        if line in (b'\\r\\n', b'\\n'): break\n"
        "        if line.lower().startswith(b'content-length:'):\n"
        "            length = int(line.split(b':', 1)[1].strip())\n"
        "    return json.loads(sys.stdin.buffer.read(length).decode('utf-8'))\n"
        "def send_msg(obj):\n"
        "    body = json.dumps(obj).encode('utf-8')\n"
        "    sys.stdout.buffer.write(f'Content-Length: {len(body)}\\r\\n\\r\\n'.encode('ascii') + body)\n"
        "    sys.stdout.buffer.flush()\n"
        "while True:\n"
        "    m = read_msg()\n"
        "    if m is None: break\n"
        "    method = m.get('method', '')\n"
        "    if method == 'exit': break\n"
        "    if 'id' in m:\n"
        "        if method == 'initialize':\n"
        "            send_msg({'jsonrpc':'2.0','id':m['id'],'result':{'capabilities':{'documentSymbolProvider':True}}})\n"
        "        elif method == 'textDocument/documentSymbol':\n"
        "            send_msg({'jsonrpc':'2.0','id':m['id'],'result':[{'name':'compute_base','kind':12}]})\n"
        "        elif method == 'textDocument/references':\n"
        "            send_msg({'jsonrpc':'2.0','id':m['id'],'result':[{'uri':'file:///src/a.cpp'}]}) \n");
    ::chmod(mock_lsp.c_str(), 0755);

    pool.set_binary_override(SourceLanguage::Cpp, mock_lsp.string());
    auto init_resp = pool.initialize(SourceLanguage::Cpp, "file:///tmp/repo");
    CHECK(init_resp.status == LspStatus::Ok, "Mock LSP initialize failed: " + init_resp.error_detail);
    CHECK(init_resp.raw_json.find("documentSymbolProvider") != std::string::npos, "Unexpected initialize payload");

    auto sym_resp = pool.document_symbol(SourceLanguage::Cpp, "file:///tmp/repo/a.cpp");
    CHECK(sym_resp.status == LspStatus::Ok, "Mock LSP documentSymbol failed");
    CHECK(sym_resp.raw_json.find("compute_base") != std::string::npos, "Missing symbol in documentSymbol response");

    auto ref_resp = pool.references(SourceLanguage::Cpp, "file:///tmp/repo/a.cpp", 1, 4);
    CHECK(ref_resp.status == LspStatus::Ok, "Mock LSP references failed");
    CHECK(ref_resp.raw_json.find("a.cpp") != std::string::npos, "Missing URI in references response");

    pool.shutdown_all();
    return true;
}

bool test_multihop_cognitive_engine_6planes_and_dag() {
    using namespace cyber::kg;
    using namespace cyber::cognitive;

    HyperKG kg;
    std::vector<uint32_t> chain;
    for (int i = 0; i < 6; ++i) {
        KgNode n;
        n.kind       = "function";
        n.name       = "stage_" + std::to_string(i);
        n.qname      = "pipe::stage_" + std::to_string(i);
        n.path       = "src/pipe.cpp";
        n.usr        = "fn:pipe:stage_" + std::to_string(i);
        n.token_cost = 6;
        n.mit_layer  = static_cast<uint8_t>((i == 1 || i == 3) ? 4 : (6 - i)); // Lower-triangular V49 compliant (contract peers share layer 4)
        chain.push_back(kg.add_node(n));
    }
    kg.add_edge(chain[0], chain[1], RelationFamily::Functional, "calls", 3);
    kg.add_edge(chain[1], chain[2], RelationFamily::Causal,     "causes", 6);
    kg.add_edge(chain[2], chain[3], RelationFamily::Structural, "depends_on", 0);
    kg.add_edge(chain[3], chain[4], RelationFamily::Temporal,   "precedes", 9);
    kg.add_edge(chain[4], chain[5], RelationFamily::HpcControl, "steers", 129);

    kg.record_crash_antibody(kg.node(chain[2]).cid, "compile_error", "missing_return", "ensure_return_stmt");
    kg.add_hyperedge(HyperedgeKind::CAbiToCSharpLibraryImport, "c_abi::stage_1", {chain[1], chain[3]});

    MultiHopCognitiveEngine engine;
    auto res = engine.retrieve(kg, kg.node(chain[0]).cid, 160, 5);

    CHECK(res.planes_active == 6, "Expected 6 active planes");
    CHECK(res.planes.kg_nodes.size() == 6, "5-hop retrieval should reach all 6 chain nodes");
    CHECK(res.planes.blast_radius.v49_ok, "V49 should be ok for descending MIT layers");
    CHECK(!res.planes.crash_antibodies.empty(), "Plane 3 crash antibodies should be populated");
    CHECK(!res.planes.external_bridges.empty(), "Plane 4 external bridges should be populated");
    CHECK(!res.planes.proof_pack.empty() && res.planes.proof_pack[0].valid, "Plane 6 proof pack must be valid");
    CHECK(res.folded_context.rfind("MULTIHOP#v1|", 0) == 0, "Folded context must begin with MULTIHOP#v1|");
    CHECK(res.tokens_used <= res.token_budget, "Folded context exceeded token budget");
    CHECK(validate_non_cot_payload(res.folded_context), "Folded context violated non-CoT rule");

    // Test execute_hop_dag() topological ordering & cycle detection
    std::vector<HopDagNode> valid_dag = {
        {2, "merge", {0, 1}, [](const auto& m) { return m.at(0) + "+" + m.at(1); }},
        {0, "left",  {},     [](const auto&)   { return "L"; }},
        {1, "right", {0},    [](const auto& m) { return m.at(0) + "R"; }}
    };
    auto dag_ok = engine.execute_hop_dag(valid_dag);
    CHECK(dag_ok.ok && !dag_ok.has_cycle, "Valid DAG should succeed");
    CHECK((dag_ok.execution_order == std::vector<uint32_t>{0, 1, 2}), "Kahn topological order mismatch");
    CHECK(dag_ok.outputs[2] == "L+LR", "DAG dataflow output mismatch");

    std::vector<HopDagNode> cyclic_dag = {
        {0, "a", {1}, {}},
        {1, "b", {0}, {}}
    };
    auto dag_cyc = engine.execute_hop_dag(cyclic_dag);
    CHECK(!dag_cyc.ok && dag_cyc.has_cycle, "Cyclic DAG must be detected");
    return true;
}

bool test_bivector_holonomy_12d() {
    using namespace cyber::cognitive;

    BivectorHolonomy::Vec12 x{};
    BivectorHolonomy::Vec12 y{};
    x[0] = 1.0; x[3] = 2.0; x[11] = -0.5;
    y[1] = 3.0; y[3] = -1.0; y[11] = 1.5;

    auto w_xy = BivectorHolonomy::wedge(x, y);
    auto w_yx = BivectorHolonomy::wedge(y, x);
    auto w_xx = BivectorHolonomy::wedge(x, x);
    CHECK(w_xy.size() == 66, "12D bivector must have exactly 66 components");
    for (size_t k = 0; k < 66; ++k) {
        CHECK(std::abs(w_xy[k] + w_yx[k]) < 1e-12, "Wedge product must be antisymmetric");
        CHECK(std::abs(w_xx[k]) < 1e-12, "x ^ x must be identically zero");
    }

    // Collinear loop has zero orientational mismatch
    std::vector<BivectorHolonomy::Vec12> flat_loop = {x, x, x};
    CHECK(BivectorHolonomy::orientational_mismatch(flat_loop) < 1e-12, "Flat loop must have 0 holonomy mismatch");

    // Non-collinear oriented loop has strictly positive orientational mismatch
    BivectorHolonomy::Vec12 z{};
    z[0] = 1.0; z[1] = 3.0;
    std::vector<BivectorHolonomy::Vec12> curved_loop = {x, y, z, x};
    double mismatch = BivectorHolonomy::orientational_mismatch(curved_loop);
    CHECK(mismatch > 0.5, "Curved 12D loop must report positive orientational mismatch");
    return true;
}

bool test_rls_cognitive_controller_16modes() {
    using namespace cyber::cognitive;

    RlsCognitiveController rls;
    RlsCognitiveController::FeatureVecQ16 x = {kOneQ16, 32768, 16384, 0, kOneQ16, 0, 8192, 0};
    RlsCognitiveController::PredictionVec target{};
    target[4]  = 58982; // ~0.90 risk for mode 4 (zero_clamping_v37)
    target[14] = 52428; // ~0.80 risk for mode 14 (sabotage_injection)

    for (int step = 0; step < 25; ++step) {
        rls.update(x, target);
    }

    auto pred = rls.predict(x);
    CHECK(pred[4] > 45000, "RLS failed to converge on failure mode 4");
    CHECK(pred[14] > 40000, "RLS failed to converge on failure mode 14");
    CHECK(pred[0] < 8192, "Quiet failure mode 0 should remain low");

    auto hints = rls.emit_preventive_hints(pred, 32768);
    CHECK(hints.size() == 2, "Expected exactly 2 preventive hints above threshold");
    CHECK(hints[0].failure_mode_id == 4 && hints[1].failure_mode_id == 14, "Hints must be sorted by risk descending");
    return true;
}

bool test_gnn_puct_mcts_with_transposition_table() {
    using namespace cyber::cognitive;

    MetaGnnOutput gnn_out;
    gnn_out.heads.resize(3);
    gnn_out.heads[0].p_seal_q16 = 16384;
    gnn_out.heads[1].p_seal_q16 = 60000; // Strong MetaGNN seal prior
    gnn_out.heads[2].p_seal_q16 = 8192;

    auto priors = GNNPUCTMCTS::priors_from_metagnn(gnn_out, {0, 1, 2});
    CHECK(priors.size() == 3, "Expected 3 MCTS priors");
    CHECK(priors[1].prior_prob > priors[0].prior_prob && priors[1].prior_prob > priors[2].prior_prob,
          "Node 1 should have highest MetaGNN prior");

    GNNPUCTMCTS mcts(1.4);
    auto expand_fn = [&](uint64_t, uint32_t) -> std::vector<MctsAction> { return priors; };
    // Deliberately merge state hashes across depth-2 paths to exercise transposition table
    auto step_fn = [](uint64_t s, uint32_t action_id) -> uint64_t {
        return (s == 1ULL) ? (100ULL + action_id) : (200ULL + (action_id % 2u));
    };
    auto eval_fn = [](uint64_t s, uint32_t) -> double {
        if (s == 101ULL || s == 201ULL) return 0.95;
        return 0.20;
    };

    auto res = mcts.search(1ULL, 64, 2, expand_fn, step_fn, eval_fn);
    CHECK(res.total_simulations == 64, "Simulation count mismatch");
    CHECK(res.best_action_id == 1, "MCTS should select highest-value/prior action 1");
    CHECK(res.transposition_hits > 0, "Expected transposition table hits");
    CHECK(mcts.transposition_table_size() >= 3, "Transposition table should store explored states");
    return true;
}

bool test_mcts_branch_agreement_measured() {
    using namespace cyber::cognitive;
    auto close = [](double a, double b) { return std::fabs(a - b) < 1e-12; };

    /* ---- agreement formula over branch content ---- */
    BranchTrace agree_a{0, {10, 11, 12}, {{12, 0.9}}};
    BranchTrace agree_b{1, {10, 11, 13}, {{12, 0.9}}};
    /* Shared leaf 12 with equal values -> value agreement +1 (S: 2 shared of 4). */
    CHECK1(close(branch_trace_agreement(agree_a, agree_b), 1.0));

    /* Same shared state, contradictory leaf value 0.1 vs 0.9 -> 1 - 2*0.8. */
    BranchTrace contra_b{1, {10, 11, 13}, {{12, 0.1}}};
    CHECK1(close(branch_trace_agreement(agree_a, contra_b), -0.6));

    /* No shared content is typed absence, not agreement and not contradiction. */
    BranchTrace disjoint{2, {99}, {{98, 0.9}}};
    CHECK1(branch_trace_agreement(agree_a, disjoint) == 0.0);

    /* Path-overlap fallback when no leaf is shared by both:
     * S_i={10,11}, S_j={10,12} -> J=1/3 -> 2/3 - 1. */
    BranchTrace path_a{0, {10, 11}, {}};
    BranchTrace path_b{1, {10, 12}, {}};
    CHECK1(close(branch_trace_agreement(path_a, path_b), -1.0 / 3.0));

    /* Matrix: symmetric, diagonal +1, and the measured flag is honest. */
    const auto matrix = branch_agreement_matrix({agree_a, agree_b, disjoint});
    CHECK1(matrix[0][0] == 1.0 && matrix[1][1] == 1.0 && matrix[2][2] == 1.0);
    CHECK1(matrix[0][1] == matrix[1][0] && matrix[0][2] == matrix[2][0]);
    CHECK1(branch_agreement_measured({agree_a, agree_b}));
    CHECK1(!branch_agreement_measured({agree_a, disjoint}));
    CHECK1(!branch_agreement_measured({agree_a}));

    /* ---- selection over the measured matrix ---- */
    MctsSearchResult single;
    single.action_stats   = {{0, 5, 0.8, 0.5}};
    single.best_action_id = 0;
    single.best_q_value   = 0.8;
    const auto single_out = select_root_with_interference(single, {agree_a}, false);
    CHECK1(single_out.result.action_stats.size() == 1);
    CHECK1(single_out.result.best_action_id == 0);
    CHECK1(single_out.receipt.source == AgreementSource::NotApplied);

    MctsSearchResult two;
    two.action_stats   = {{0, 5, 0.5, 0.5}, {1, 5, 0.5, 0.5}};
    two.best_action_id = 0;
    two.best_q_value   = 0.5;
    const auto agreeing = select_root_with_interference(
        two, {BranchTrace{0, {10, 11}, {{11, 0.8}}}, BranchTrace{1, {10, 11}, {{11, 0.8}}}}, false);
    CHECK1(agreeing.receipt.agreement_measured);
    CHECK1(agreeing.receipt.source == AgreementSource::MeasuredBranchContent);
    CHECK1(agreeing.receipt.agreement[0][1] == 1.0);
    /* r*(r1+r2) = 0.5 > r^2 = 0.25: agreeing branches amplify. */
    CHECK1(agreeing.receipt.ranked[0].interference_power > 0.25);

    const std::vector<BranchTrace> conflicting_traces = {
        BranchTrace{0, {10}, {{10, 1.0}}}, BranchTrace{1, {10}, {{10, 0.0}}}};
    const auto conflicting = select_root_with_interference(two, conflicting_traces, false);
    CHECK1(close(conflicting.receipt.agreement[0][1], -1.0));
    for (const auto& score : conflicting.receipt.ranked) {
        CHECK1(std::fabs(score.interference_power) < 1e-12);
    }

    /* Deterministic: a repeat produces the same ordering and powers. */
    const auto conflicting_again = select_root_with_interference(two, conflicting_traces, false);
    CHECK1(conflicting_again.result.best_action_id == conflicting.result.best_action_id);
    CHECK1(conflicting_again.receipt.ranked[0].id == conflicting.receipt.ranked[0].id);
    CHECK1(conflicting_again.receipt.ranked[0].interference_power ==
           conflicting.receipt.ranked[0].interference_power);

    /* ---- cut-wire reproduces PUCT-only, interference changes the branch ---- */
    MctsSearchResult skewed;
    skewed.action_stats   = {{0, 9, 0.7, 0.5}, {1, 6, 0.6, 0.5}, {2, 6, 0.6, 0.5}};
    skewed.best_action_id = 0;
    skewed.best_q_value   = 0.7;
    const std::vector<BranchTrace> skewed_traces = {
        BranchTrace{0, {100, 400, 401}, {{400, 0.7}}},
        BranchTrace{1, {101, 500, 501}, {{500, 0.6}}},
        BranchTrace{2, {102, 500, 501}, {{500, 0.6}}},
    };
    const auto cut = select_root_with_interference(skewed, skewed_traces, true);
    CHECK1(cut.receipt.cut_wire_puct_only);
    CHECK1(cut.receipt.source == AgreementSource::NotApplied);
    CHECK1(cut.result.receipt.source == AgreementSource::NotApplied);
    CHECK1(cut.result.receipt.cut_wire_puct_only);
    CHECK1(cut.result.best_action_id == 0);
    CHECK1(cut.result.action_stats[0].action_id == 0);

    const auto measured = select_root_with_interference(skewed, skewed_traces, false);
    CHECK1(measured.receipt.source == AgreementSource::MeasuredBranchContent);
    CHECK1(measured.receipt.agreement[0][1] == 0.0);  /* disjoint -> orthogonal */
    CHECK1(measured.receipt.agreement[1][2] == 1.0);  /* shared leaves agree    */
    /* Z = 0.7 + i(0.6+0.6): power0 = 0.49, power1 = power2 = 0.72. PUCT alone
     * picks action 0; interference picks the mutually agreeing action 1. */
    CHECK1(measured.result.best_action_id == 1);
    CHECK1(measured.result.best_action_id != cut.result.best_action_id);

    CHECK1(std::string(agreement_source_label(AgreementSource::MeasuredBranchContent)) ==
           "measured:branch-content");
    CHECK1(std::string(agreement_source_label(AgreementSource::HeuristicQValues)) ==
           "heuristic:q-values");

    std::cout << "[INTERFERENCE] source="
              << agreement_source_label(measured.receipt.source) << " measured="
              << (measured.receipt.agreement_measured ? 1 : 0) << " agreement=[";
    for (size_t i = 0; i < measured.receipt.agreement.size(); ++i) {
        if (i != 0) std::cout << ",";
        std::cout << "[";
        for (size_t j = 0; j < measured.receipt.agreement[i].size(); ++j) {
            if (j != 0) std::cout << ",";
            std::cout << measured.receipt.agreement[i][j];
        }
        std::cout << "]";
    }
    std::cout << "] powers=[";
    for (size_t i = 0; i < measured.receipt.ranked.size(); ++i) {
        if (i != 0) std::cout << ",";
        std::cout << measured.receipt.ranked[i].id << ":" << measured.receipt.ranked[i].interference_power;
    }
    std::cout << "] puct_best=" << cut.result.best_action_id
              << " measured_best=" << measured.result.best_action_id << "\n";
    return true;
}

bool test_mcts_search_measured_interference_default() {
    using namespace cyber::cognitive;

    unsetenv("CYBER_MCTS_INTERFERENCE");
    unsetenv("CYBER_MCTS_PUCT_ONLY");

    auto expand_fn = [](uint64_t, uint32_t) -> std::vector<MctsAction> {
        return {MctsAction{0, 0, 1.0 / 3.0}, MctsAction{1, 1, 1.0 / 3.0}, MctsAction{2, 2, 1.0 / 3.0}};
    };
    auto step_fn = [](uint64_t s, uint32_t action_id) -> uint64_t {
        if (s == 1ULL) return 100ULL + action_id;         /* root branches      */
        if (s == 100ULL) return 400ULL + action_id;        /* branch 0: unique   */
        if (s == 101ULL || s == 102ULL) return 500ULL + (action_id % 2u); /* 1,2 share */
        return 900ULL + (s % 7ULL);
    };
    auto eval_fn = [](uint64_t s, uint32_t) -> double {
        if (s == 100ULL || (s >= 400ULL && s < 500ULL)) return 0.7;
        if (s == 101ULL || s == 102ULL || (s >= 500ULL && s < 600ULL)) return 0.6;
        return 0.5;
    };

    setenv("CYBER_MCTS_PUCT_ONLY", "1", 1);
    GNNPUCTMCTS puct_only(1.4);
    const auto cut_res = puct_only.search(1ULL, 64, 2, expand_fn, step_fn, eval_fn);
    unsetenv("CYBER_MCTS_PUCT_ONLY");

    GNNPUCTMCTS measured(1.4);
    const auto measured_res = measured.search(1ULL, 64, 2, expand_fn, step_fn, eval_fn);

    CHECK(cut_res.best_action_id == 0, "PUCT alone prefers the q=0.7 branch");
    CHECK(measured_res.best_action_id == 1, "measured agreement promotes branch 1");
    CHECK(measured_res.best_action_id != cut_res.best_action_id,
          "interference must change the chosen branch vs PUCT alone");

    /* The search result itself carries the labelled receipt. */
    CHECK(measured_res.receipt.source == AgreementSource::MeasuredBranchContent,
          "measured selection must label its receipt");
    CHECK(measured_res.receipt.agreement_measured,
          "receipt must record that agreement was measured");
    CHECK(!measured_res.receipt.cut_wire_puct_only, "cut-wire must be off by default");
    CHECK(measured_res.receipt.ranked_action_ids.size() == measured_res.action_stats.size(),
          "receipt must carry the ranked action ids");
    CHECK(measured_res.receipt.ranked_action_ids.front() == measured_res.best_action_id,
          "ranked order must match the selected best action");
    CHECK(cut_res.receipt.cut_wire_puct_only, "cut-wire run must be labelled");
    CHECK(cut_res.receipt.source == AgreementSource::NotApplied,
          "cut-wire run must not claim interference was applied");

    /* Deterministic: a fresh identical search yields the same choice. */
    GNNPUCTMCTS repeat(1.4);
    const auto repeat_res = repeat.search(1ULL, 64, 2, expand_fn, step_fn, eval_fn);
    CHECK(repeat_res.best_action_id == measured_res.best_action_id,
          "measured interference must be deterministic");
    return true;
}

bool test_mcts_receipt_matches_pure_agreement_and_config() {
    using namespace cyber::cognitive;

    /* Branch 0 and 1 share the same states and leaf but contradict on its
     * value (v = -1, path p = +1). Branch 2 is disjoint (agreement 0). All
     * q-values are equal, so branch 0 is the reference (smallest id). */
    MctsSearchResult three;
    three.action_stats   = {{0, 5, 0.5, 0.5}, {1, 5, 0.5, 0.5}, {2, 5, 0.5, 0.5}};
    three.best_action_id = 0;
    three.best_q_value   = 0.5;
    const std::vector<BranchTrace> traces = {
        BranchTrace{0, {10, 11, 12}, {{12, 0.0}}},
        BranchTrace{1, {10, 11, 12}, {{12, 1.0}}},
        BranchTrace{2, {99, 98}, {{98, 0.5}}},
    };

    AgreementMetricConfig value_only;                 /* documented defaults */
    AgreementMetricConfig blended;
    blended.path_weight = 1.0;

    const auto value_out = select_root_with_interference(three, traces, false, value_only);
    const auto blend_out = select_root_with_interference(three, traces, false, blended);

    /* The receipt matrix is exactly the pure function's output, and the digest
     * pins it. */
    const auto pure_value = branch_agreement_matrix(traces, value_only);
    const auto pure_blend = branch_agreement_matrix(traces, blended);
    CHECK1(blend_out.receipt.agreement == pure_blend);
    CHECK1(blend_out.result.receipt.agreement == pure_blend);
    CHECK1(value_out.receipt.agreement == pure_value);
    CHECK1(blend_out.receipt.agreement_digest == agreement_matrix_digest(pure_blend));
    CHECK1(value_out.receipt.agreement_digest != blend_out.receipt.agreement_digest);

    /* Defaults reproduce the value-first rule; blending path overlap moves
     * a_01 from -1 to 0. */
    CHECK1(value_out.receipt.agreement[0][1] == -1.0);
    CHECK1(blend_out.receipt.agreement[0][1] == 0.0);
    CHECK1(value_out.receipt.agreement[0][2] == 0.0);  /* disjoint stays typed */

    /* Weights are actually used by the ranking: value-only prefers the
     * disjoint branch 2 (powers 0,0,1), while the blend prefers branch 1
     * (powers 1,2,2). */
    CHECK1(value_out.result.best_action_id == 2);
    CHECK1(blend_out.result.best_action_id == 1);
    CHECK1(value_out.result.best_action_id != blend_out.result.best_action_id);

    /* A pair below the minimum shared-evidence threshold is typed orthogonal
     * instead of being scored from one coincidental state. */
    AgreementMetricConfig strict;
    strict.min_shared_evidence = 0.5;
    BranchTrace path_a{0, {10, 11, 12}, {}};
    BranchTrace path_b{1, {10, 20, 21}, {}};  /* J = 1/5 = 0.2 */
    CHECK1(branch_trace_agreement(path_a, path_b) < 0.0);
    CHECK1(branch_trace_agreement(path_a, path_b, strict) == 0.0);

    std::cout << "[RECEIPT] source=" << agreement_source_label(blend_out.receipt.source)
              << " digest=" << blend_out.receipt.agreement_digest
              << " ranked=[";
    for (size_t i = 0; i < blend_out.receipt.ranked_action_ids.size(); ++i) {
        if (i != 0) std::cout << ",";
        std::cout << blend_out.receipt.ranked_action_ids[i];
    }
    std::cout << "] best=" << blend_out.result.best_action_id << "\n";

    /* Machine-readable receipt for the verification record. */
    std::cout << "[RECEIPT-JSON] {\"source\":\""
              << agreement_source_label(blend_out.receipt.source)
              << "\",\"cut_wire\":false,\"agreement_measured\":"
              << (blend_out.receipt.agreement_measured ? "true" : "false")
              << ",\"agreement_digest\":" << blend_out.receipt.agreement_digest
              << ",\"agreement\":[";
    for (size_t i = 0; i < blend_out.receipt.agreement.size(); ++i) {
        if (i != 0) std::cout << ",";
        std::cout << "[";
        for (size_t j = 0; j < blend_out.receipt.agreement[i].size(); ++j) {
            if (j != 0) std::cout << ",";
            std::cout << blend_out.receipt.agreement[i][j];
        }
        std::cout << "]";
    }
    std::cout << "],\"ranked_action_ids\":[";
    for (size_t i = 0; i < blend_out.receipt.ranked_action_ids.size(); ++i) {
        if (i != 0) std::cout << ",";
        std::cout << blend_out.receipt.ranked_action_ids[i];
    }
    std::cout << "],\"best_action_id\":" << blend_out.result.best_action_id << "}\n";
    return true;
}

bool test_cegis_sketch_solver_interval_pruning() {
    using namespace cyber::cognitive;

    // Interval arithmetic sanity
    Interval a{-2, 3};
    Interval b{4, 5};
    auto prod = Interval::mul(a, b);
    CHECK(prod.lo == -10 && prod.hi == 15, "Interval::mul bounds incorrect");

    // Solve bounded AST holes h0, h1 in [-8, 8] such that h0 * x + h1 == 3 * x + 5 for x in {0, 1, -2, 4}
    std::vector<SketchHole> holes = {
        {"slope_hole", {-8, 8}},
        {"bias_hole",  {-8, 8}}
    };
    const std::vector<int64_t> test_xs = {0, 1, -2, 4};

    auto verify_fn = [&](const std::vector<int64_t>& cand) -> std::optional<CegisCounterexample> {
        for (int64_t x : test_xs) {
            if (cand[0] * x + cand[1] != 3 * x + 5) {
                return CegisCounterexample{{x, 3 * x + 5}, "mismatch at x=" + std::to_string(x)};
            }
        }
        return std::nullopt;
    };

    auto check_cex_fn = [](const std::vector<int64_t>& cand, const CegisCounterexample& cex) -> bool {
        int64_t x = cex.witness_inputs[0];
        int64_t y = cex.witness_inputs[1];
        return cand[0] * x + cand[1] == y;
    };

    // Interval feasibility constraint: for x = 1, h0 * 1 + h1 must contain 8
    auto interval_ok_fn = [](const std::vector<Interval>& box) -> bool {
        Interval sum = Interval::add(box[0], box[1]);
        return sum.contains(8);
    };

    CegisSketchSolver solver;
    auto res = solver.solve(holes, verify_fn, check_cex_fn, interval_ok_fn, 64);
    CHECK(res.solved, "CEGIS failed to solve linear AST sketch");
    CHECK(res.assignment.size() == 2 && res.assignment[0] == 3 && res.assignment[1] == 5,
          "CEGIS assignment mismatch");
    CHECK(res.counterexamples_learned >= 1, "Expected CEGIS to learn counterexamples");
    CHECK(res.candidates_pruned > 0, "Expected interval pruning to eliminate infeasible boxes");
    return true;
}

bool test_qhd_partitioner_hostile_board_argon_scoreboard() {
    using namespace cyber::cognitive;

    // 1. CurvatureCalibratedQHDPartitioner on 2 strongly coupled clusters (0,1,2) and (3,4,5)
    std::vector<std::vector<double>> W = {
        {0, 5, 5, 0.1, 0, 0},
        {5, 0, 5, 0, 0, 0},
        {5, 5, 0, 0, 0.1, 0},
        {0.1, 0, 0, 0, 6, 6},
        {0, 0, 0.1, 6, 0, 6},
        {0, 0, 0, 6, 6, 0}
    };
    std::vector<double> curv = {0.1, 0.1, 0.2, 0.2, 0.1, 0.1};

    CurvatureCalibratedQHDPartitioner qhd;
    auto part = qhd.partition(W, curv, 2, 0.15);
    CHECK(part.assignments.size() == 6, "Partition size mismatch");
    CHECK(part.assignments[0] == part.assignments[1] && part.assignments[1] == part.assignments[2],
          "Cluster A should co-locate in same shard");
    CHECK(part.assignments[3] == part.assignments[4] && part.assignments[4] == part.assignments[5],
          "Cluster B should co-locate in same shard");
    CHECK(part.assignments[0] != part.assignments[3], "Clusters A and B should be in distinct shards");
    CHECK(part.modularity > 0.35 && part.objective > 0.30, "Expected high modularity minus lease penalty");

    // 2. Hostile3PersonaBoard
    Hostile3PersonaBoard board;
    PatchProposal good{"prop_clean", true, true, 0.10, false, 8, 64, 1.2, 5.0, true};
    auto v_good = board.evaluate(good);
    CHECK(v_good.approved && v_good.approvals == 3, "Clean proposal should pass 3/3 personas");

    PatchProposal bad{"prop_sabotaged", true, true, 0.10, true, 120, 64, 8.0, 5.0, false};
    auto v_bad = board.evaluate(bad);
    CHECK(!v_bad.approved && v_bad.approvals < 3, "Sabotaged/over-budget proposal must be vetoed");

    // 3. ArgonPlus12AxisScoreboard (ARGON_PLUS_MIN_RATIO = 0.95)
    ArgonPlus12AxisScoreboard sb;
    std::array<AxisScore, 12> passing_axes;
    std::array<AxisScore, 12> failing_axes;
    for (size_t i = 0; i < 12; ++i) {
        passing_axes[i] = {"axis_" + std::to_string(i), 0.97, 1.0};
        failing_axes[i] = {"axis_" + std::to_string(i), (i < 6) ? 0.96 : 0.84, 1.0};
    }
    auto rep_pass = sb.evaluate(passing_axes);
    CHECK(rep_pass.passed && rep_pass.weighted_ratio >= ArgonPlus12AxisScoreboard::ARGON_PLUS_MIN_RATIO,
          "0.97 average should pass ArgonPlus12AxisScoreboard");
    CHECK(rep_pass.failing_axes.empty(), "Passing scoreboard should have 0 failing axes");

    auto rep_fail = sb.evaluate(failing_axes);
    CHECK(!rep_fail.passed && rep_fail.weighted_ratio < ArgonPlus12AxisScoreboard::ARGON_PLUS_MIN_RATIO,
          "0.90 average must fail ArgonPlus12AxisScoreboard");
    CHECK(rep_fail.failing_axes.size() == 6, "Expected 6 failing axes below 0.95");

    return true;
}

bool test_edge_assertion_generation_supersede() {
    using namespace cyber::kg;

    HyperKG kg;
    KgNode a;
    a.kind = "function"; a.name = "assertion_a"; a.qname = "assert::a";
    a.path = "src/a.cpp"; a.usr = "fn:assert:a"; a.token_cost = 6;
    a.cid = compute_symbol_cid("live", a.kind, a.qname, a.path, a.usr);
    KgNode b;
    b.kind = "function"; b.name = "assertion_b"; b.qname = "assert::b";
    b.path = "src/b.cpp"; b.usr = "fn:assert:b"; b.token_cost = 6;
    b.cid = compute_symbol_cid("live", b.kind, b.qname, b.path, b.usr);
    const uint32_t ia = kg.add_node(a);
    const uint32_t ib = kg.add_node(b);
    CHECK(ia != 0xFFFFFFFFu && ib != 0xFFFFFFFFu, "assertion fixture nodes must be accepted");

    // Existing node CID dedup stays intact.
    const uint32_t ia_again = kg.add_node(a);
    CHECK(ia_again == ia && kg.total_node_count() == 2, "CID dedup must return the existing node");

    // ---- metadata round-trip ----
    EdgeAssertion g1;
    g1.producer = "lsp"; g1.confidence = 58982; g1.evidence_sha256 = "aa11"; g1.generation = 1;
    auto o1 = kg.assert_edge(ia, ib, RelationFamily::Functional, "calls", g1, 3, 1.0f);
    CHECK(o1.verdict == AssertionVerdict::Accepted && o1.edge_index == 0, "first assertion must be Accepted");
    CHECK(kg.edge_count() == 1 && kg.current_generation() == 1, "first assertion must create one edge at gen 1");
    {
        const KgEdge& e = kg.edges()[0];
        CHECK(e.assertion.producer == "lsp" && e.assertion.confidence == 58982 &&
              e.assertion.evidence_sha256 == "aa11" && e.assertion.generation == 1,
              "assertion metadata must round-trip through the edge record");
        CHECK(e.relation_id == 3 && e.relation_name == "calls", "legacy edge fields must be preserved");
    }

    // ---- supersede by generation ----
    EdgeAssertion g2 = g1;
    g2.producer = "linker"; g2.confidence = 65536; g2.evidence_sha256 = "bb22"; g2.generation = 2;
    auto o2 = kg.assert_edge(ia, ib, RelationFamily::Functional, "calls", g2);
    CHECK(o2.verdict == AssertionVerdict::Superseded && o2.edge_index == 0, "gen 2 must supersede gen 1");
    CHECK(kg.edge_count() == 1, "supersede must not create a parallel edge");
    CHECK(kg.edges()[0].assertion.generation == 2 && kg.edges()[0].assertion.evidence_sha256 == "bb22",
          "winning assertion must be the gen 2 assertion");
    CHECK(kg.current_generation() == 2, "current generation must track the maximum");

    // ---- equal-generation conflict is typed ----
    EdgeAssertion g2c = g2;
    g2c.producer = "heuristic"; g2c.evidence_sha256 = "cc33";
    auto o3 = kg.assert_edge(ia, ib, RelationFamily::Functional, "calls", g2c);
    CHECK(o3.verdict == AssertionVerdict::ConflictEqualGeneration, "equal gen + different evidence must conflict");
    CHECK(kg.assertion_conflicts().size() == 1, "conflict must be recorded");
    CHECK(kg.assertion_conflicts()[0].incumbent.evidence_sha256 == "bb22" &&
          kg.assertion_conflicts()[0].challenger.evidence_sha256 == "cc33",
          "conflict must name both assertions");
    CHECK(kg.edges()[0].assertion.evidence_sha256 == "bb22",
          "conflict must never silently replace the incumbent");

    // ---- duplicate is idempotent ----
    auto o4 = kg.assert_edge(ia, ib, RelationFamily::Functional, "calls", g2);
    CHECK(o4.verdict == AssertionVerdict::Duplicate, "identical assertion must be Duplicate");
    CHECK(kg.edges()[0].assertion.generation == 2, "duplicate must not change the winner");

    // ---- stale generation is history-only ----
    EdgeAssertion g1s = g1;
    g1s.evidence_sha256 = "dd44";
    auto o5 = kg.assert_edge(ia, ib, RelationFamily::Functional, "calls", g1s);
    CHECK(o5.verdict == AssertionVerdict::StaleGeneration, "lower generation must be Stale");
    CHECK(kg.edges()[0].assertion.generation == 2 && kg.edges()[0].assertion.evidence_sha256 == "bb22",
          "stale assertion must not win");
    auto hist = kg.assertion_history(0);
    CHECK(hist.size() == 4, "history must be append-only (accepted, superseded, conflict, stale)");
    CHECK(hist[0].evidence_sha256 == "aa11" && hist[1].evidence_sha256 == "bb22" &&
          hist[2].evidence_sha256 == "cc33" && hist[3].evidence_sha256 == "dd44",
          "history must preserve arrival order");

    // ---- pinning a query to an old generation returns the old view ----
    auto s0 = kg.snapshot_at_generation(0);
    CHECK(s0.edges.empty(), "generation 0 cannot see a generation-1 edge");
    auto s1 = kg.snapshot_at_generation(1);
    CHECK(s1.edges.size() == 1 && s1.edges[0].assertion.evidence_sha256 == "aa11",
          "pin to generation 1 must return the old view");
    auto s2 = kg.snapshot_at_generation(2);
    CHECK(s2.edges.size() == 1 && s2.edges[0].assertion.evidence_sha256 == "bb22",
          "pin to generation 2 must return the new view");
    auto s99 = kg.snapshot_at_generation(99);
    CHECK(s99.edges.size() == 1 && s99.edges[0].assertion.evidence_sha256 == "bb22",
          "pin beyond the head must return the head view");
    auto at1 = kg.assertion_at(0, 1);
    CHECK(at1.has_value() && at1->evidence_sha256 == "aa11", "assertion_at must resolve the pinned winner");
    CHECK(s1.sha256_pin != s2.sha256_pin, "different generations must produce different pins");

    // ---- determinism ----
    CHECK(kg.snapshot_at_generation(1).sha256_pin == s1.sha256_pin,
          "snapshot pin must be deterministic across calls");

    HyperKG kg2;
    const uint32_t ja = kg2.add_node(a);
    const uint32_t jb = kg2.add_node(b);
    kg2.assert_edge(ja, jb, RelationFamily::Functional, "calls", g1, 3, 1.0f);
    kg2.assert_edge(ja, jb, RelationFamily::Functional, "calls", g2);
    CHECK(kg2.snapshot_at_generation(2).sha256_pin == s2.sha256_pin,
          "identical histories must produce identical pins");

    // ---- legacy unstamped edges keep append-only behaviour ----
    HyperKG legacy;
    const uint32_t lx = legacy.add_node(a);
    const uint32_t ly = legacy.add_node(b);
    CHECK(legacy.add_edge(lx, ly, RelationFamily::Structural, "depends_on"), "legacy edge 1 must be accepted");
    CHECK(legacy.add_edge(lx, ly, RelationFamily::Structural, "depends_on"), "legacy edge 2 must be accepted");
    CHECK(legacy.edge_count() == 2, "unstamped legacy edges must stay append-only");
    CHECK(legacy.edges()[0].assertion.generation == 0 && legacy.current_generation() == 0,
          "legacy edges carry an unstamped generation-0 assertion");
    return true;
}

} // namespace

int main() {
    if (std::getenv("CYBER_LIVE_KG_CHILD_REPO") != nullptr) return live_kg_child_scenario();
    struct TestCase {
        const char* name;
        bool (*fn)();
    };

    const TestCase suite[] = {
        {"cw_regex_in_kg_wave_c1",                          test_cw_regex_in_kg_wave_c1},
        {"live_inotify_lattice_daemon_and_registry",        test_live_inotify_lattice_daemon_and_registry},
        {"lattice_start_above_legacy_192mib_baseline",      test_lattice_start_above_legacy_192mib_baseline},
        {"kg_defect_visibility_bus_and_v37_guard",          test_kg_defect_visibility_bus_and_v37_guard},
        {"relationship_synthesizer_simhash_lsh",            test_relationship_synthesizer_simhash_lsh},
        {"lsp_session_pool_framing_and_nodata",             test_lsp_session_pool_framing_and_nodata},
        {"multihop_cognitive_engine_6planes_and_dag",       test_multihop_cognitive_engine_6planes_and_dag},
        {"bivector_holonomy_12d",                           test_bivector_holonomy_12d},
        {"rls_cognitive_controller_16modes",                test_rls_cognitive_controller_16modes},
        {"gnn_puct_mcts_with_transposition_table",          test_gnn_puct_mcts_with_transposition_table},
        {"mcts_branch_agreement_measured",                   test_mcts_branch_agreement_measured},
        {"mcts_search_measured_interference_default",        test_mcts_search_measured_interference_default},
        {"mcts_receipt_matches_pure_agreement_and_config",   test_mcts_receipt_matches_pure_agreement_and_config},
        {"cegis_sketch_solver_interval_pruning",            test_cegis_sketch_solver_interval_pruning},
        {"qhd_partitioner_hostile_board_argon_scoreboard",  test_qhd_partitioner_hostile_board_argon_scoreboard},
        {"edge_assertion_generation_supersede",             test_edge_assertion_generation_supersede},
    };

    for (const auto& tc : suite) {
        if (tc.fn()) {
            std::cout << "[PASS] " << tc.name << "\n";
            ++g_tests_passed;
        }
    }

    std::cout << "\nWave C1 Live KG & Cognitive Test Summary: "
              << g_tests_passed << " passed, " << g_tests_failed << " failed.\n";
    return (g_tests_failed == 0) ? 0 : 1;
}
