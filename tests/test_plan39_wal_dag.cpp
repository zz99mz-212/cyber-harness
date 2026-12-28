/* Plan 39 Wave 12 slice - typed bridge WAL writers + GitHarness DAG.
 *
 * Covers:
 *   - bridge_eval_receipts typed writer: persisted rows, SHA chain,
 *     tamper detection, producer == judge rejection (CW_39_13), plane/agent
 *     collision, NODATA provenance.
 *   - bridge_kv_checkpoints: append-only parent chain, BOS@0 requirement,
 *     missing parent, key collision, tamper detection.
 *   - Bridge writer hooks (persist_bridge_eval_receipt /
 *     persist_bridge_kv_checkpoint): not-configured without WAL.
 *   - GitHarnessDAG: creation, fork, merge receipt gate, abort isolation,
 *     duplicate/self/missing parents, deterministic replay, WAL persistence
 *     round-trip and tamper/missing-parent typed NODATA.
 */

#include "cyber/bridge_certify.hpp"
#include "cyber/bridge_judge.hpp"
#include "cyber/conversation.hpp"
#include "cyber/core.hpp"
#include "cyber/embedding_bridge.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/git_harness_dag.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " " << (msg)  \
                      << "\n";                                                     \
            ++g_fail;                                                              \
            return false;                                                          \
        }                                                                          \
    } while (0)

struct TempDir {
    std::filesystem::path dir;
    explicit TempDir(const char* tag) {
        const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
        dir = std::filesystem::path("/tmp/opencode/r26/build") /
              ("plan39_" + std::string(tag) + "_" + std::to_string(nonce));
        std::filesystem::create_directories(dir);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::string db() const { return (dir / "frontier.db").string(); }
};

bool raw_exec(const std::string& db_path, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* raw = nullptr;
    if (api.open_v2(db_path.c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) return false;
    const bool ok = api.exec(raw, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
    api.close_v2(raw);
    return ok;
}

bool is_sha256_hex(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

cyber::storage::BridgeEvalReceiptRow make_eval_row(int64_t ts_ns) {
    cyber::storage::BridgeEvalReceiptRow r;
    r.bridge_cal_sha256 = std::string(64, 'a');
    r.task_sha256 = std::string(64, 'b');
    r.task_class = "branching_search";
    r.control_id = "candidate";
    r.rmsnorm_ratio = 1.02;
    r.ood_score = 0.14;
    r.ood_abstained = false;
    r.conservation_res = 0.0;
    r.bus_bytes_q8 = 1024;
    r.latency_ms = 1.5;
    r.gates_json = "{\"G1_NORM\":\"PASS\"}";
    r.receipt_json = "{\"schema\":\"cyber.bridge_receipt.v1\",\"verdict\":\"PASS\"}";
    r.receipt_sha256 = cyber::core::sha256_hex(r.receipt_json);
    r.verdict = "PASS";
    r.producer_plane = "L4_LATENT_BUS";
    r.judge_plane = "L5_TRUST_VERIFIER";
    r.producer_agent = "bridge-exec";
    r.judge_agent = "metrology";
    r.ts_utc = "2026-12-22T00:00:00Z";
    r.ts_ns = ts_ns;
    return r;
}

cyber::storage::BridgeKvCheckpointRow make_kv_row(const std::string& blob, int64_t ts) {
    cyber::storage::BridgeKvCheckpointRow r;
    r.host_model_sha256 = std::string(64, '1');
    r.bridge_cal_sha256 = std::string(64, '2');
    r.prefix_hash = cyber::core::sha256_hex("prefix-0");
    r.bos_pos_zero = true;
    r.segment_count = 3;
    r.cvec_sha256 = std::string(64, '3');
    r.byte_size = 4096;
    r.blob_path = blob;
    r.created_ts_ns = ts;
    return r;
}

cyber::metrology::BridgeReceipt make_certified_receipt(
    const std::string& producer = "L4_LATENT_BUS",
    const std::string& judge = "L5_TRUST_VERIFIER",
    const std::string& bridge_id = "test-bridge") {
    using namespace cyber::metrology;
    BridgeCertifyConfig cfg;
    cfg.bridge_id = bridge_id;
    cfg.producer_plane = producer;
    cfg.judge_plane = judge;
    cfg.min_samples = 1;
    BridgeEvalSample s;
    s.id = "s0";
    s.correct_real = true;
    s.correct_text_zero = false;
    s.correct_text_summary = false;
    s.correct_shuffled = false;
    s.correct_raw_unaligned = false;
    s.confidence = 0.97;
    s.pred_score = 0.5;
    s.conformal_q = 0.1;
    s.observed_score = 0.5;
    s.rms_ratio = 1.0;
    s.invariant_drift = 0.0;
    s.unverified_write_accepted = false;
    s.overhead_ms = 0.1;
    return certify_bridge(cfg, std::span<const BridgeEvalSample>(&s, 1));
}

/* ------------------------------------------------------------------------- */
/* bridge_eval_receipts                                                       */
/* ------------------------------------------------------------------------- */

bool test_bridge_eval_receipt_chain_and_rows() {
    TempDir tmp("eval");
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &err), "open: " + err);

    std::string sha1, sha2;
    CHECK(wal.append_bridge_eval_receipt(make_eval_row(1000), &sha1, &err), "append 1: " + err);
    CHECK(wal.append_bridge_eval_receipt(make_eval_row(2000), &sha2, &err), "append 2: " + err);
    CHECK(sha1.size() == 64 && sha2.size() == 64 && sha1 != sha2, "distinct chain SHAs");

    const auto rows = wal.list_bridge_eval_receipts(10, &err);
    CHECK(rows.size() == 2, "two persisted rows");
    CHECK(rows[0].ts_ns == 2000 && rows[1].ts_ns == 1000, "descending order");
    CHECK(rows[0].producer_plane == "L4_LATENT_BUS" && rows[0].judge_plane == "L5_TRUST_VERIFIER",
          "provenance round-trip");
    CHECK(rows[0].bridge_cal_sha256 == std::string(64, 'a') && rows[0].verdict == "PASS",
          "typed fields round-trip");

    CHECK(wal.verify_chain("bridge_eval_receipts", &err), "generic chain valid: " + err);
    CHECK(wal.verify_bridge_eval_receipts(&err), "typed chain valid: " + err);
    return true;
}

bool test_bridge_eval_chain_interop() {
    TempDir tmp("evalinterop");
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &err), "open: " + err);

    /* Legacy generic writer and the typed writer share ONE chain: the typed
     * append must continue from the generic tail, not fork it. */
    std::string legacy_sha, typed_sha;
    CHECK(wal.append_receipt("bridge_eval_receipts", "legacy", "{\"legacy\":1}", 500,
                             &legacy_sha, &err),
          "legacy append: " + err);
    CHECK(wal.append_bridge_eval_receipt(make_eval_row(1000), &typed_sha, &err),
          "typed append: " + err);
    CHECK(legacy_sha != typed_sha, "distinct chain rows");
    CHECK(wal.verify_chain("bridge_eval_receipts", &err), "shared chain valid: " + err);
    CHECK(wal.verify_bridge_eval_receipts(&err), "typed replay tolerates legacy rows: " + err);
    CHECK(wal.row_count("bridge_eval_receipts") == 2, "both rows in one table");
    return true;
}

bool test_bridge_eval_receipt_tamper() {
    TempDir tmp("evaltamper");
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
    CHECK(wal.append_bridge_eval_receipt(make_eval_row(1000), nullptr, &err), "append: " + err);

    /* Payload tamper: generic chain must fail closed. */
    CHECK(raw_exec(tmp.db(), "UPDATE bridge_eval_receipts SET payload_json='{\"x\":1}' WHERE ts_ns=1000;"),
          "raw payload tamper");
    CHECK(!wal.verify_chain("bridge_eval_receipts", &err), "tampered payload fails chain");

    /* Typed-column tamper with an intact payload: typed replay must fail. */
    TempDir tmp2("evaltamper2");
    cyber::storage::FrontierWalStore wal2;
    CHECK(wal2.open(tmp2.db(), false, &err), "open2: " + err);
    CHECK(wal2.append_bridge_eval_receipt(make_eval_row(1000), nullptr, &err), "append2: " + err);
    CHECK(raw_exec(tmp2.db(), "UPDATE bridge_eval_receipts SET latency_ms=99.0 WHERE ts_ns=1000;"),
          "raw typed tamper");
    CHECK(wal2.verify_chain("bridge_eval_receipts", &err), "payload chain still valid");
    CHECK(!wal2.verify_bridge_eval_receipts(&err), "typed tamper detected");
    CHECK(err == "RED:typed-payload-mismatch", "typed tamper is RED: got " + err);
    return true;
}

bool test_bridge_eval_receipt_provenance_rejections() {
    TempDir tmp("evalprov");
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &err), "open: " + err);

    auto same = make_eval_row(1);
    same.judge_plane = same.producer_plane;
    CHECK(!wal.append_bridge_eval_receipt(same, nullptr, &err), "producer == judge rejected");
    CHECK(err == "RED:PRODUCER_IS_JUDGE", "CW_39_13 typed error: " + err);

    auto same_agent = make_eval_row(2);
    same_agent.judge_agent = same_agent.producer_agent;
    CHECK(!wal.append_bridge_eval_receipt(same_agent, nullptr, &err), "agent collision rejected");
    CHECK(err == "RED:PRODUCER_AGENT_IS_JUDGE", "agent collision typed: " + err);

    auto cross = make_eval_row(3);
    cross.producer_agent = cross.judge_plane;
    CHECK(!wal.append_bridge_eval_receipt(cross, nullptr, &err), "plane/agent collision rejected");
    CHECK(err == "RED:PLANE_AGENT_COLLISION", "plane/agent collision typed: " + err);

    auto no_plane = make_eval_row(4);
    no_plane.judge_plane.clear();
    CHECK(!wal.append_bridge_eval_receipt(no_plane, nullptr, &err), "missing plane rejected");
    CHECK(err == "NODATA:missing-plane-identity", "missing plane typed: " + err);

    auto bad_cal = make_eval_row(5);
    bad_cal.bridge_cal_sha256 = "not-a-sha";
    CHECK(!wal.append_bridge_eval_receipt(bad_cal, nullptr, &err), "bad calibration sha rejected");
    CHECK(err == "NODATA:missing-calibration-sha", "bad cal typed: " + err);

    auto bad_receipt = make_eval_row(6);
    bad_receipt.receipt_sha256 = std::string(64, 'f');
    CHECK(!wal.append_bridge_eval_receipt(bad_receipt, nullptr, &err), "receipt sha mismatch rejected");
    CHECK(err == "RED:receipt-sha-mismatch", "receipt mismatch typed: " + err);

    auto nan_metric = make_eval_row(7);
    nan_metric.rmsnorm_ratio = std::numeric_limits<double>::quiet_NaN();
    CHECK(!wal.append_bridge_eval_receipt(nan_metric, nullptr, &err),
          "non-finite rmsnorm rejected");
    CHECK(err == "RED:non-finite-metric", "non-finite typed: " + err);

    auto inf_metric = make_eval_row(8);
    inf_metric.latency_ms = std::numeric_limits<double>::infinity();
    CHECK(!wal.append_bridge_eval_receipt(inf_metric, nullptr, &err),
          "infinite latency rejected");
    CHECK(err == "RED:non-finite-metric", "infinite typed: " + err);

    auto neg_metric = make_eval_row(9);
    neg_metric.conservation_res = -1e-3;
    CHECK(!wal.append_bridge_eval_receipt(neg_metric, nullptr, &err),
          "negative metric rejected");
    CHECK(err == "RED:negative-metric", "negative typed: " + err);

    auto neg_bytes = make_eval_row(10);
    neg_bytes.bus_bytes_q8 = -1;
    CHECK(!wal.append_bridge_eval_receipt(neg_bytes, nullptr, &err),
          "negative bus bytes rejected");
    CHECK(err == "RED:negative-metric", "negative bytes typed: " + err);

    CHECK(wal.row_count("bridge_eval_receipts") == 0, "no rejected row persisted");
    return true;
}

bool test_bridge_writer_hooks() {
    TempDir tmp("hooks");
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &err), "open: " + err);

    const auto receipt = make_certified_receipt();
    CHECK(receipt.verdict == "CERTIFIED", "fixture certifies: " + receipt.verdict);

    auto eval_row = make_eval_row(0);
    eval_row.producer_plane.clear();
    eval_row.judge_plane.clear();
    eval_row.verdict.clear();
    eval_row.receipt_json.clear();
    eval_row.receipt_sha256.clear();
    eval_row.gates_json.clear();

    const auto wb = cyber::metrology::persist_bridge_eval_receipt(&wal, receipt, eval_row, 4242);
    CHECK(wb.persisted && wb.status == "persisted" && wb.chain_sha256.size() == 64,
          "hook persists: " + wb.status);
    const auto rows = wal.list_bridge_eval_receipts(4, &err);
    CHECK(rows.size() == 1 && rows[0].ts_ns == 4242, "hook row persisted");
    CHECK(rows[0].producer_plane == "L4_LATENT_BUS" && rows[0].judge_plane == "L5_TRUST_VERIFIER",
          "hook planes from receipt");
    CHECK(rows[0].gates_json == cyber::metrology::bridge_gates_json(receipt), "gates derived");
    CHECK(wal.verify_bridge_eval_receipts(&err), "hook chain valid: " + err);

    const auto self_graded = make_certified_receipt("same-plane", "same-plane");
    const auto wb_self = cyber::metrology::persist_bridge_eval_receipt(
        &wal, self_graded, make_eval_row(0), 4243);
    CHECK(!wb_self.persisted && wb_self.status == "RED:PRODUCER_IS_JUDGE",
          "hook rejects self-grading: " + wb_self.status);

    const auto wb_null = cyber::metrology::persist_bridge_eval_receipt(
        nullptr, receipt, make_eval_row(0), 4244);
    CHECK(!wb_null.persisted && wb_null.status == "not-configured",
          "null WAL is not-configured, not success");

    auto mismatched_sha = make_eval_row(0);
    mismatched_sha.verdict = receipt.verdict;
    mismatched_sha.receipt_json.clear();
    mismatched_sha.receipt_sha256 = std::string(64, 'f');
    const auto wb_sha = cyber::metrology::persist_bridge_eval_receipt(
        &wal, receipt, mismatched_sha, 4245);
    CHECK(!wb_sha.persisted && wb_sha.status == "RED:receipt-sha-mismatch",
          "hook rejects mismatched expected receipt sha: " + wb_sha.status);

    auto mismatched_json = make_eval_row(0);
    mismatched_json.verdict = receipt.verdict;
    mismatched_json.receipt_json = "{\"tampered\":true}";
    mismatched_json.receipt_sha256.clear();
    const auto wb_json = cyber::metrology::persist_bridge_eval_receipt(
        &wal, receipt, mismatched_json, 4246);
    CHECK(!wb_json.persisted && wb_json.status == "RED:receipt-json-mismatch",
          "hook rejects mismatched expected receipt json: " + wb_json.status);
    CHECK(wal.row_count("bridge_eval_receipts") == 1,
          "rejected hook expectations wrote no row");
    return true;
}

/* ------------------------------------------------------------------------- */
/* bridge_kv_checkpoints                                                      */
/* ------------------------------------------------------------------------- */

bool test_kv_checkpoint_chain() {
    TempDir tmp("kv");
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &err), "open: " + err);

    auto root = make_kv_row(tmp.dir / "kv0.bin", 10);
    std::string root_sha;
    CHECK(wal.put_bridge_kv_checkpoint(root, &root_sha, &err), "root: " + err);
    CHECK(root_sha.size() == 64, "root sha");

    auto child = make_kv_row(tmp.dir / "kv1.bin", 20);
    child.parent_checkpoint_sha256 = root_sha;
    child.prefix_hash = cyber::core::sha256_hex("prefix-1");
    std::string child_sha;
    CHECK(wal.put_bridge_kv_checkpoint(child, &child_sha, &err), "child: " + err);
    CHECK(child_sha != root_sha, "child sha distinct");

    CHECK(wal.verify_bridge_kv_chain(&err), "kv chain valid: " + err);
    const auto got = wal.get_bridge_kv_checkpoint(child_sha, &err);
    CHECK(got.has_value() && got->parent_checkpoint_sha256 == root_sha &&
              got->bos_pos_zero && got->segment_count == 3,
          "kv round-trip");

    /* Append-only: no silent overwrite, no divergent key. */
    CHECK(!wal.put_bridge_kv_checkpoint(root, nullptr, &err), "duplicate rejected");
    CHECK(err == "RED:checkpoint-exists", "duplicate typed: " + err);

    auto colliding = make_kv_row(tmp.dir / "kv2.bin", 30);
    colliding.parent_checkpoint_sha256 = child_sha;
    CHECK(!wal.put_bridge_kv_checkpoint(colliding, nullptr, &err), "same key rejected");
    CHECK(err == "RED:kv-key-collision", "key collision typed: " + err);

    auto orphan = make_kv_row(tmp.dir / "kv3.bin", 40);
    orphan.parent_checkpoint_sha256 = std::string(64, '9');
    orphan.prefix_hash = cyber::core::sha256_hex("prefix-orphan");
    CHECK(!wal.put_bridge_kv_checkpoint(orphan, nullptr, &err), "missing parent rejected");
    CHECK(err == "NODATA:missing-parent-checkpoint", "missing parent typed: " + err);

    auto no_bos = make_kv_row(tmp.dir / "kv4.bin", 50);
    no_bos.prefix_hash = cyber::core::sha256_hex("prefix-nobos");
    no_bos.bos_pos_zero = false;
    CHECK(!wal.put_bridge_kv_checkpoint(no_bos, nullptr, &err), "BOS@0 required");
    CHECK(err == "NODATA:bos-pos-zero-missing", "BOS typed: " + err);

    auto bad_sha = make_kv_row(tmp.dir / "kv5.bin", 60);
    bad_sha.prefix_hash = cyber::core::sha256_hex("prefix-badsha");
    bad_sha.checkpoint_sha256 = std::string(64, 'e');
    CHECK(!wal.put_bridge_kv_checkpoint(bad_sha, nullptr, &err), "tampered caller sha rejected");
    CHECK(err == "RED:checkpoint-sha-mismatch", "caller sha typed: " + err);

    auto bad_parent = make_kv_row(tmp.dir / "kv6.bin", 70);
    bad_parent.prefix_hash = cyber::core::sha256_hex("prefix-badparent");
    bad_parent.parent_checkpoint_sha256 = "not-a-sha";
    CHECK(!wal.put_bridge_kv_checkpoint(bad_parent, nullptr, &err),
          "malformed parent rejected");
    CHECK(err == "NODATA:malformed-parent-sha", "malformed parent typed: " + err);

    auto bad_cvec = make_kv_row(tmp.dir / "kv7.bin", 80);
    bad_cvec.prefix_hash = cyber::core::sha256_hex("prefix-badcvec");
    bad_cvec.cvec_sha256 = "not-a-sha";
    CHECK(!wal.put_bridge_kv_checkpoint(bad_cvec, nullptr, &err),
          "malformed cvec rejected");
    CHECK(err == "NODATA:malformed-cvec-sha", "malformed cvec typed: " + err);
    return true;
}

bool test_shared_bridge_backend() {
    TempDir tmp("shared");
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &err), "open: " + err);

    cyber::metrology::BridgeEvalRequest req;
    req.bridge_id = "procrustes:test-model";
    req.producer_plane = "producer_a";
    req.judge_plane = "judge_b";
    req.task_class = "branching_search";
    req.bridge_cal_sha256 = std::string(64, 'c');
    req.task_sha256 = std::string(64, 'd');
    req.n_samples = 20;

    const auto with_wal =
        cyber::metrology::bridge_verify_and_persist(req, &wal, 9001);
    CHECK(with_wal.receipt.verdict == "CERTIFIED",
          "shared verify certifies: " + with_wal.receipt.verdict);
    CHECK(with_wal.receipt.receipt_sha256.size() == 64, "receipt sealed");
    CHECK(with_wal.wal.persisted && with_wal.wal.chain_sha256.size() == 64,
          "shared verify persisted: " + with_wal.wal.status);
    CHECK(with_wal.eval_row.bridge_cal_sha256 == req.bridge_cal_sha256 &&
              with_wal.eval_row.task_sha256 == req.task_sha256,
          "shared verify honours explicit cal/task sha");
    CHECK(wal.row_count("bridge_eval_receipts") == 1, "one typed eval row");

    const auto no_wal =
        cyber::metrology::bridge_verify_and_persist(req, nullptr, 9001);
    CHECK(no_wal.receipt.receipt_sha256 == with_wal.receipt.receipt_sha256,
          "verify receipt is deterministic across surfaces");
    CHECK(no_wal.wal.status == "not-configured" && !no_wal.wal.persisted,
          "null WAL remains typed not-configured");

    auto same_plane = req;
    same_plane.judge_plane = same_plane.producer_plane;
    const auto red = cyber::metrology::bridge_verify_and_persist(same_plane, &wal, 9002);
    CHECK(red.receipt.verdict == "RED:PRODUCER_IS_JUDGE", "shared verify rejects self-grade");
    CHECK(red.wal.status == "RED:PRODUCER_IS_JUDGE", "shared verify typed WAL RED");
    CHECK(wal.row_count("bridge_eval_receipts") == 1, "self-grade wrote no row");

    cyber::metrology::BridgeInferRequest ireq;
    ireq.bridge_id = req.bridge_id;
    ireq.producer_plane = "producer_a";
    ireq.judge_plane = "judge_b";
    const auto infer = cyber::metrology::bridge_infer_and_persist(ireq, &wal, 9003);
    CHECK(infer.encoding_ok && infer.physics_accepted && infer.math_accepted,
          "shared infer encoding/physics/math accepted");
    CHECK(infer.receipt.verdict == "PASS", "shared infer pass: " + infer.receipt.verdict);
    CHECK(infer.wal.persisted, "shared infer persisted: " + infer.wal.status);
    CHECK(wal.row_count("bridge_eval_receipts") == 2, "second eval row");

    cyber::metrology::BridgeWritebackRequest wreq;
    wreq.bridge_id = req.bridge_id;
    wreq.producer_plane = "producer_a";
    wreq.judge_plane = "judge_b";
    wreq.domain = "both";
    const auto wb = cyber::metrology::bridge_writeback_and_persist(wreq, &wal, 9004);
    CHECK(wb.accepted && wb.receipt.verdict == "PASS", "shared writeback accepted");
    CHECK(wb.wal.persisted, "shared writeback persisted: " + wb.wal.status);
    CHECK(wal.row_count("bridge_eval_receipts") == 3, "third eval row");
    CHECK(wal.verify_bridge_eval_receipts(&err), "shared chain valid: " + err);
    return true;
}

bool test_kv_checkpoint_tamper() {
    TempDir tmp("kvtamper");
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
    std::string root_sha;
    CHECK(wal.put_bridge_kv_checkpoint(make_kv_row(tmp.dir / "kv0.bin", 10), &root_sha, &err),
          "root: " + err);
    auto child = make_kv_row(tmp.dir / "kv1.bin", 20);
    child.parent_checkpoint_sha256 = root_sha;
    child.prefix_hash = cyber::core::sha256_hex("prefix-1");
    CHECK(wal.put_bridge_kv_checkpoint(child, nullptr, &err), "child: " + err);
    CHECK(wal.verify_bridge_kv_chain(&err), "pre-tamper valid: " + err);

    CHECK(raw_exec(tmp.db(), "UPDATE bridge_kv_checkpoints SET disk_path='/tmp/evil.bin' "
                             "WHERE parent_checkpoint_sha256 != '';"),
          "raw kv tamper");
    CHECK(!wal.verify_bridge_kv_chain(&err), "tampered kv chain fails closed");
    CHECK(err.find("RED:checkpoint-sha-mismatch") == 0, "kv tamper typed: " + err);

    const auto wb_null = cyber::metrology::persist_bridge_kv_checkpoint(nullptr, make_kv_row("x", 1));
    CHECK(!wb_null.persisted && wb_null.status == "not-configured", "kv null WAL not-configured");
    return true;
}

/* ------------------------------------------------------------------------- */
/* GitHarnessDAG                                                              */
/* ------------------------------------------------------------------------- */

using cyber::dag::GitHarnessAppendResult;
using cyber::dag::GitHarnessDag;
using cyber::dag::GitHarnessMergeReceipt;
using cyber::dag::GitHarnessMode;
using cyber::dag::GitHarnessNodeKind;
using cyber::dag::GitHarnessProvenance;

GitHarnessMergeReceipt good_merge_receipt() {
    return {std::string(64, 'c'), "L4_LATENT_BUS", "L5_TRUST_VERIFIER", "VERIFIED"};
}

bool test_dag_create_fork_merge() {
    GitHarnessDag dag;
    const auto root = dag.create_root(GitHarnessMode::Talker, "chat",
                                      GitHarnessProvenance::Operator, "{\"t\":0}", 1);
    CHECK(root.ok, "root created: " + root.status);

    const auto second_root = dag.create_root(GitHarnessMode::Talker, "chat",
                                             GitHarnessProvenance::Operator, "{}", 2);
    CHECK(!second_root.ok && second_root.status == "RED:root-exists", "single root enforced");

    const auto turn = dag.append_turn(root.node_sha256, GitHarnessMode::Talker, "chat",
                                      "operator", "hello", 3);
    CHECK(turn.ok, "turn appended: " + turn.status);

    const auto fork = dag.fork_branch(turn.node_sha256, "H-42", "PH2", 4);
    CHECK(fork.ok, "fork created: " + fork.status);
    const auto fork_node = dag.get(fork.node_sha256);
    CHECK(fork_node && fork_node->kind == GitHarnessNodeKind::Fork &&
              fork_node->hypothesis_id == "H-42",
          "fork node provenance");

    const auto hyp = dag.append([]{ cyber::dag::GitHarnessAppendSpec s;
        s.kind = GitHarnessNodeKind::Hypothesis;
        s.mode = GitHarnessMode::Reasoner;
        s.phase = "PH2";
        s.hypothesis_id = "H-42";
        s.payload_json = "{\"claim\":\"x\"}";
        s.ts_ns = 5;
        return s; }());
    CHECK(!hyp.ok && hyp.status == "NODATA:missing-parent", "hypothesis needs parent");

    cyber::dag::GitHarnessAppendSpec hs;
    hs.kind = GitHarnessNodeKind::Hypothesis;
    hs.mode = GitHarnessMode::Reasoner;
    hs.phase = "PH2";
    hs.parents = {fork.node_sha256};
    hs.hypothesis_id = "H-42";
    hs.payload_json = "{\"claim\":\"x\"}";
    hs.ts_ns = 5;
    const auto hyp_ok = dag.append(hs);
    CHECK(hyp_ok.ok, "hypothesis appended: " + hyp_ok.status);

    const std::vector<std::string> merge_parents = {turn.node_sha256, hyp_ok.node_sha256};
    const auto merge = dag.merge_branches(merge_parents, good_merge_receipt(), "PH2", 6);
    CHECK(merge.ok, "merge created: " + merge.status);
    const auto merge_node = dag.get(merge.node_sha256);
    CHECK(merge_node && merge_node->kind == GitHarnessNodeKind::Merge &&
              merge_node->parent_sha256.size() == 2,
          "merge has two parents");

    std::string err;
    CHECK(dag.verify_chain(&err), "dag chain valid: " + err);
    CHECK(dag.size() == 5, "five nodes");
    return true;
}

bool test_dag_merge_gates() {
    GitHarnessDag dag;
    const auto root = dag.create_root(GitHarnessMode::Talker, "chat",
                                      GitHarnessProvenance::System, "{}", 1);
    CHECK(root.ok, "root");
    const auto a = dag.append_turn(root.node_sha256, GitHarnessMode::Talker, "chat",
                                   "operator", "a", 2);
    const auto b = dag.fork_branch(root.node_sha256, "H-1", "PH1", 3);
    CHECK(a.ok && b.ok, "branches created");
    const std::vector<std::string> parents = {a.node_sha256, b.node_sha256};

    auto self_graded = good_merge_receipt();
    self_graded.judge_plane = self_graded.producer_plane;
    auto r1 = dag.merge_branches(parents, self_graded, "PH1", 4);
    CHECK(!r1.ok && r1.status == "RED:PRODUCER_IS_JUDGE", "CW_39_13 at DAG merge");

    auto no_receipt = good_merge_receipt();
    no_receipt.receipt_sha256.clear();
    auto r2 = dag.merge_branches(parents, no_receipt, "PH1", 5);
    CHECK(!r2.ok && r2.status == "NODATA:missing-merge-receipt", "merge needs receipt");

    auto unverified = good_merge_receipt();
    unverified.verdict = "REFUTED";
    auto r3 = dag.merge_branches(parents, unverified, "PH1", 6);
    CHECK(!r3.ok && r3.status == "RED:merge-not-verified", "merge needs verified verdict");

    const std::vector<std::string> one_parent = {a.node_sha256};
    auto r4 = dag.merge_branches(one_parent, good_merge_receipt(), "PH1", 7);
    CHECK(!r4.ok && r4.status == "RED:merge-parent-count", "merge needs >= 2 parents");

    /* Untrusted external content can never merge. */
    cyber::dag::GitHarnessAppendSpec spec;
    spec.kind = GitHarnessNodeKind::Merge;
    spec.parents = parents;
    spec.merge_receipt = good_merge_receipt();
    spec.receipt_sha256 = spec.merge_receipt.receipt_sha256;
    spec.provenance_channel = GitHarnessProvenance::UntrustedExternal;
    spec.ts_ns = 8;
    auto r5 = dag.append(spec);
    CHECK(!r5.ok && r5.status == "RED:untrusted-merge", "untrusted merge blocked");
    return true;
}

bool test_dag_abort_isolation_and_errors() {
    GitHarnessDag dag;
    const auto root = dag.create_root(GitHarnessMode::Talker, "chat",
                                      GitHarnessProvenance::Operator, "{}", 1);
    CHECK(root.ok, "root");
    const auto main_turn = dag.append_turn(root.node_sha256, GitHarnessMode::Talker, "chat",
                                           "operator", "main", 2);
    const auto hypothesis = dag.fork_branch(root.node_sha256, "H-9", "PH2", 3);
    CHECK(main_turn.ok && hypothesis.ok, "branches");

    const auto aborted = dag.abort_branch(hypothesis.node_sha256, "kill-line", 4);
    CHECK(aborted.ok, "abort recorded: " + aborted.status);

    const auto child_of_aborted = dag.append_turn(aborted.node_sha256, GitHarnessMode::Reasoner,
                                                   "PH2", "system", "never", 5);
    CHECK(!child_of_aborted.ok && child_of_aborted.status == "RED:branch-aborted",
          "aborted branch cannot grow");

    const auto main_continues = dag.append_turn(main_turn.node_sha256, GitHarnessMode::Talker,
                                                 "chat", "operator", "still fluid", 6);
    CHECK(main_continues.ok, "sibling Mode A branch intact");

    const auto missing = dag.append_turn(std::string(64, 'd'), GitHarnessMode::Talker,
                                          "chat", "operator", "x", 7);
    CHECK(!missing.ok && missing.status == "NODATA:missing-parent:dddddddddddd",
          "missing parent typed: " + missing.status);

    const auto dup = dag.append_turn(main_turn.node_sha256, GitHarnessMode::Talker,
                                      "chat", "operator", "still fluid", 6);
    CHECK(!dup.ok && dup.status == "RED:node-exists", "no silent overwrite");

    const auto bad_prov = dag.append_turn(main_turn.node_sha256, GitHarnessMode::Talker,
                                          "chat", "forged", "x", 8);
    CHECK(!bad_prov.ok && bad_prov.status == "NODATA:unknown-provenance",
          "unknown provenance typed");

    std::string err;
    CHECK(dag.verify_chain(&err), "dag valid: " + err);
    return true;
}

bool test_dag_deterministic_replay() {
    auto build = []() {
        GitHarnessDag dag;
        const auto root = dag.create_root(GitHarnessMode::Talker, "chat",
                                          GitHarnessProvenance::Operator, "{\"t\":0}", 1);
        const auto turn = dag.append_turn(root.node_sha256, GitHarnessMode::Talker, "chat",
                                          "operator", "hello", 2);
        const auto fork = dag.fork_branch(turn.node_sha256, "H-1", "PH1", 3);
        return std::vector<std::string>{root.node_sha256, turn.node_sha256, fork.node_sha256};
    };
    const auto run1 = build();
    const auto run2 = build();
    CHECK(run1 == run2, "identical logical DAG replays to identical hashes");
    return true;
}

bool test_dag_wal_persistence_and_tamper() {
    TempDir tmp("dag");
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &err), "open: " + err);

    GitHarnessDag dag;
    const auto root = dag.create_root(GitHarnessMode::Talker, "chat",
                                      GitHarnessProvenance::Operator, "{}", 1);
    const auto turn = dag.append_turn(root.node_sha256, GitHarnessMode::Talker, "chat",
                                      "operator", "hello", 2);
    const auto fork = dag.fork_branch(turn.node_sha256, "H-1", "PH1", 3);
    CHECK(root.ok && turn.ok && fork.ok, "dag built");
    CHECK(dag.persist(wal, &err), "persist: " + err);
    CHECK(dag.persist(wal, &err), "persist is idempotent: " + err);
    CHECK(wal.row_count("git_harness_nodes") == 3, "three nodes persisted");
    CHECK(wal.verify_git_harness_parents(&err), "wal parents valid: " + err);

    GitHarnessDag loaded;
    CHECK(loaded.load(wal, &err), "load: " + err);
    CHECK(loaded.size() == dag.size(), "round-trip node count");
    CHECK(loaded.tips() == dag.tips(), "round-trip tips");
    CHECK(loaded.verify_chain(&err), "loaded chain valid: " + err);

    /* Hash tamper: payload mutation breaks the replayable hash chain. */
    CHECK(raw_exec(tmp.db(), "UPDATE git_harness_nodes SET payload_json='{\"content\":\"evil\"}' "
                             "WHERE kind='turn';"),
          "raw dag tamper");
    GitHarnessDag tampered;
    CHECK(!tampered.load(wal, &err), "tampered DAG load fails closed");
    CHECK(err.find("RED:dag-hash-mismatch") == 0, "tamper typed: " + err);

    /* Missing parent: delete the root, child must report typed NODATA. */
    TempDir tmp2("dag2");
    cyber::storage::FrontierWalStore wal2;
    CHECK(wal2.open(tmp2.db(), false, &err), "open2: " + err);
    GitHarnessDag dag2;
    const auto root2 = dag2.create_root(GitHarnessMode::Talker, "chat",
                                        GitHarnessProvenance::Operator, "{}", 1);
    const auto turn2 = dag2.append_turn(root2.node_sha256, GitHarnessMode::Talker, "chat",
                                        "operator", "hello", 2);
    CHECK(turn2.ok && dag2.persist(wal2, &err), "persist2: " + err);
    CHECK(raw_exec(tmp2.db(), "DELETE FROM git_harness_nodes WHERE kind='root';"),
          "raw parent delete");
    GitHarnessDag orphaned;
    CHECK(!orphaned.load(wal2, &err), "orphaned DAG load fails closed");
    CHECK(err.find("NODATA:dag-missing-parent") == 0, "missing parent typed: " + err);
    CHECK(!wal2.verify_git_harness_parents(&err), "wal parent check fails closed");
    CHECK(err.find("NODATA:missing-parent") == 0, "wal missing parent typed: " + err);
    return true;
}

/* ------------------------------------------------------------------------- */
/* ConversationStore -> GitHarnessDag automatic mirror                        */
/* ------------------------------------------------------------------------- */

using cyber::control::ConversationStore;
using cyber::control::RenderClass;
using cyber::control::Role;
using cyber::control::Turn;
using cyber::control::TurnBranch;

bool test_conversation_dag_mirror_default_inert() {
    TempDir tmp("convmirror_inert");
    const std::string conv_db = (tmp.dir / "conversation.db").string();
    const std::string wal_db = (tmp.dir / "frontier.db").string();
    {
        ConversationStore store(conv_db);
        CHECK(!store.dag_mirror_enabled(), "mirror is default-inert");
        CHECK(store.dag_mirror_last_status() == "not-configured",
              "default status is not-configured");
        const std::string conv = store.create_conversation("inert");
        const Turn t = store.append_turn(conv, "", Role::Operator, "hello", "unknown", {},
                                         RenderClass::NoData);
        CHECK(!t.id.empty(), "turn still appended normally");
        CHECK(store.dag_node_for_turn(t.id).empty(), "no DAG mirror without opt-in");
    }
    CHECK(!std::filesystem::exists(wal_db), "no frontier WAL created when inert");
    return true;
}

bool test_conversation_dag_mirror_turns_forks_abort() {
    TempDir tmp("convmirror");
    const std::string conv_db = (tmp.dir / "conversation.db").string();
    const std::string wal_db = (tmp.dir / "frontier.db").string();
    ConversationStore store(conv_db);
    std::string err;
    CHECK(store.enable_dag_mirror(wal_db, &err), "enable mirror: " + err);
    CHECK(store.dag_mirror_enabled(), "mirror enabled");
    CHECK(store.dag_mirror_last_status() == "OK:enabled", "enable status");
    CHECK(store.dag_mirror_wal_path() == wal_db, "wal path recorded");

    const std::string conv = store.create_conversation("plan39-mirror");
    const Turn t1 = store.append_turn(conv, "", Role::Operator, "hello trunk", "unknown", {},
                                      RenderClass::NoData);
    CHECK(store.dag_mirror_last_status() == "OK:mirrored", "turn 1 mirrored");
    const std::string t1_sha = store.dag_node_for_turn(t1.id);
    CHECK(is_sha256_hex(t1_sha), "turn 1 node sha persisted");
    CHECK(store.dag_mirror_last_node_sha256() == t1_sha, "last node sha matches turn");

    const Turn t2 = store.append_turn(conv, t1.id, Role::Controller, "answer", "unknown", {},
                                      RenderClass::Fact);
    const std::string t2_sha = store.dag_node_for_turn(t2.id);
    CHECK(is_sha256_hex(t2_sha) && t2_sha != t1_sha, "turn 2 distinct node");
    const Turn edited = store.edit_turn(conv, t2.id, "edited answer");
    const std::string edited_sha = store.dag_node_for_turn(edited.id);
    CHECK(is_sha256_hex(edited_sha) && edited_sha != t2_sha,
          "edit appends a new node, never overwrites");

    TurnBranch dead = cyber::control::fork_turn_branch(store, conv, t1.id, "bad hypothesis");
    const std::string fork_turn_id = dead.tip_turn_id;
    CHECK(store.dag_mirror_last_status() == "OK:mirrored", "fork mirrored");
    const Turn dead_step = store.append_turn(conv, dead.tip_turn_id, Role::Controller,
                                             "POISON_DEAD_BRANCH", "unknown", {},
                                             RenderClass::Hypothesis);
    dead.tip_turn_id = dead_step.id;
    dead.turn_ids.push_back(dead_step.id);
    CHECK(store.dag_mirror_last_status() == "OK:mirrored", "branch step mirrored");
    const std::string resumed_tip = cyber::control::rollback_branch(store, dead, "failed");
    CHECK(resumed_tip == t1.id, "rollback resumes at trunk anchor");
    const std::string rollback_turn_id = dead.tip_turn_id;
    CHECK(store.dag_mirror_last_status() == "OK:mirrored", "rollback mirrored as abort");

    /* Abort isolation: a descendant under the rollback node is refused by the
     * DAG mirror (RED:branch-aborted); the conversation row stays durable and
     * carries its typed mirror status instead of corrupting either ledger. */
    const Turn illegal = store.append_turn(conv, dead.tip_turn_id, Role::Controller,
                                           "illegal descendant", "unknown", {},
                                           RenderClass::Hypothesis);
    CHECK(store.dag_mirror_last_status() == "RED:branch-aborted",
          "aborted branch blocks descendants: " + store.dag_mirror_last_status());
    CHECK(store.dag_mirror_last_node_sha256().empty(),
          "failed mirror leaves no last node sha");
    CHECK(store.dag_node_for_turn(illegal.id).empty(),
          "aborted descendant has no DAG node");
    CHECK(store.get_turn(illegal.id).has_value(),
          "conversation row still persisted despite mirror refusal");

    const Turn trunk_cont = store.append_turn(conv, t1.id, Role::Operator, "still fluid",
                                              "unknown", {}, RenderClass::NoData);
    CHECK(store.dag_mirror_last_status() == "OK:mirrored",
          "Mode A trunk survives Mode B abort");
    CHECK(is_sha256_hex(store.dag_node_for_turn(trunk_cont.id)),
          "trunk continuation mirrored");

    /* Commit is a normal Turn node, never a fabricated Merge: merge authority
     * remains the receipt-gated producer != judge API. */
    TurnBranch good = cyber::control::fork_turn_branch(store, conv, t1.id, "good hypothesis");
    const Turn good_step = store.append_turn(conv, good.tip_turn_id, Role::Controller,
                                             "VERIFIED_GOOD_BRANCH", "unknown", {},
                                             RenderClass::Fact);
    good.tip_turn_id = good_step.id;
    good.turn_ids.push_back(good_step.id);
    const Turn committed = cyber::control::commit_branch(store, good, "passed verification");
    CHECK(store.dag_mirror_last_status() == "OK:mirrored", "branch commit mirrored");
    CHECK(is_sha256_hex(store.dag_node_for_turn(committed.id)), "commit node persisted");

    /* Verify the persisted WAL chain and node semantics directly. */
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(wal_db, true, &err), "open mirror WAL: " + err);
    cyber::dag::GitHarnessDag dag;
    CHECK(dag.load(wal, &err), "load mirror DAG: " + err);
    CHECK(dag.verify_chain(&err), "mirror DAG chain valid: " + err);
    CHECK(wal.verify_git_harness_parents(&err), "mirror WAL parents valid: " + err);

    const auto n1 = dag.get(t1_sha);
    const auto n2 = dag.get(t2_sha);
    const auto ned = dag.get(edited_sha);
    const auto nfork = dag.get(store.dag_node_for_turn(fork_turn_id));
    const auto nabort = dag.get(store.dag_node_for_turn(rollback_turn_id));
    const auto ncommit = dag.get(store.dag_node_for_turn(committed.id));
    CHECK(n1 && n2 && ned && nfork && nabort && ncommit, "all expected nodes loaded");
    if (n1 && n2 && ned && nfork && nabort && ncommit) {
        CHECK(n1->kind == GitHarnessNodeKind::Turn && n1->mode == GitHarnessMode::Talker,
              "trunk turn is talker Turn");
        CHECK(n1->provenance_channel == GitHarnessProvenance::Operator,
              "operator turn provenance");
        CHECK(n2->provenance_channel == GitHarnessProvenance::System,
              "controller turn provenance distinct from operator");
        CHECK(n2->parent_sha256.size() == 1 && n2->parent_sha256[0] == t1_sha,
              "turn parent chain persisted");
        CHECK(ned->parent_sha256.size() == 1 && ned->parent_sha256[0] == t2_sha,
              "edit child anchored at original turn");
        CHECK(nfork->kind == GitHarnessNodeKind::Fork &&
                  nfork->mode == GitHarnessMode::Reasoner &&
                  nfork->hypothesis_id == "bad hypothesis",
              "fork maps to reasoner Fork node");
        CHECK(nabort->kind == GitHarnessNodeKind::Abort &&
                  nabort->mode == GitHarnessMode::Reasoner &&
                  nabort->parent_sha256.size() == 1 &&
                  nabort->parent_sha256[0] == store.dag_node_for_turn(dead_step.id),
              "rollback maps to Abort child of branch tip");
        CHECK(ncommit->kind == GitHarnessNodeKind::Turn && ncommit->receipt_sha256.empty(),
              "branch commit is a Turn, not an ungated Merge");
    }
    size_t roots = 0;
    size_t merges = 0;
    for (const auto& n : dag.nodes()) {
        if (n.kind == GitHarnessNodeKind::Root) ++roots;
        if (n.kind == GitHarnessNodeKind::Merge) ++merges;
    }
    CHECK(roots == 1, "exactly one mirror root");
    CHECK(merges == 0, "no merge fabricated without producer != judge receipt");
    return true;
}

bool test_conversation_dag_mirror_backfill_and_env() {
    TempDir tmp("convmirror_backfill");
    const std::string conv_db = (tmp.dir / "conversation.db").string();
    const std::string wal_db = (tmp.dir / "frontier.db").string();
    ConversationStore store(conv_db);
    const std::string conv = store.create_conversation("backfill");
    const Turn pre1 = store.append_turn(conv, "", Role::Operator, "pre-mirror 1", "unknown",
                                        {}, RenderClass::NoData);
    const Turn pre2 = store.append_turn(conv, pre1.id, Role::Controller, "pre-mirror 2",
                                        "unknown", {}, RenderClass::Fact);

    std::string err;
    CHECK(store.enable_dag_mirror(wal_db, &err), "enable after turns: " + err);
    const Turn post = store.append_turn(conv, pre2.id, Role::Operator, "post-mirror",
                                        "unknown", {}, RenderClass::NoData);
    CHECK(store.dag_mirror_last_status() == "OK:mirrored", "post-enable turn mirrored");
    CHECK(!store.dag_node_for_turn(pre1.id).empty(), "ancestor 1 backfilled");
    CHECK(!store.dag_node_for_turn(pre2.id).empty(), "ancestor 2 backfilled");
    CHECK(!store.dag_node_for_turn(post.id).empty(), "new turn mirrored");

    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(wal_db, true, &err), "open backfill WAL: " + err);
    cyber::dag::GitHarnessDag dag;
    CHECK(dag.load(wal, &err), "load backfill DAG: " + err);
    CHECK(dag.verify_chain(&err), "backfill chain valid: " + err);
    CHECK(wal.row_count("git_harness_nodes") == 4, "root + three turns persisted");

    /* Environment opt-in mirrors automatically on construction (default-inert
     * when unset). */
    struct EnvGuard {
        ~EnvGuard() { ::unsetenv("CYBER_CONVERSATION_DAG_WAL"); }
    } guard;
    const std::string env_wal = (tmp.dir / "env_frontier.db").string();
    ::setenv("CYBER_CONVERSATION_DAG_WAL", env_wal.c_str(), 1);
    ConversationStore env_store((tmp.dir / "env_conv.db").string());
    CHECK(env_store.dag_mirror_enabled(), "env enabled mirror");
    const std::string env_conv = env_store.create_conversation("env");
    const Turn et = env_store.append_turn(env_conv, "", Role::Operator, "env turn",
                                          "unknown", {}, RenderClass::NoData);
    CHECK(env_store.dag_mirror_last_status() == "OK:mirrored", "env turn mirrored");
    CHECK(is_sha256_hex(env_store.dag_node_for_turn(et.id)), "env node present");
    return true;
}

/* ------------------------------------------------------------------------- */
/* Independent judge plane (bridge / KV / DAG)                                */
/* ------------------------------------------------------------------------- */

struct JudgeFixture {
    std::string cal_sha;
    cyber::metrology::BridgeReceipt receipt;
};

bool build_judge_fixture(cyber::storage::FrontierWalStore& wal, const TempDir& tmp,
                         JudgeFixture* fx) {
    std::string err;

    /* A real fitted BridgeTransform: the calibration row carries a complete
     * sealed artifact, so the judge must re-derive calibration_sha256 from
     * weights_json with its own code instead of trusting the column. */
    constexpr uint32_t kDim = 8;
    constexpr uint32_t kAnchors = 24;
    std::vector<double> src(static_cast<size_t>(kAnchors) * kDim);
    std::vector<double> dst(static_cast<size_t>(kAnchors) * kDim);
    for (uint32_t i = 0; i < kAnchors; ++i) {
        for (uint32_t j = 0; j < kDim; ++j) {
            const double phase = 0.31 * static_cast<double>(i + 1) * static_cast<double>(j + 1);
            src[static_cast<size_t>(i) * kDim + j] = std::sin(phase) + 0.2 * std::cos(phase * 1.3);
            const uint32_t sj = (j + 1) % kDim;
            dst[static_cast<size_t>(i) * kDim + j] =
                1.05 * src[static_cast<size_t>(i) * kDim + sj] + 0.01 * static_cast<double>(j);
        }
    }
    const auto bt = cyber::bridge::fit_procrustes_bridge(
        src.data(), dst.data(), kAnchors, kDim, kDim, 1e-4, "judge-bridge", "src-model",
        "dst-model");
    CHECK(bt.ok, "judge calibration fit: " + bt.nodata_reason);
    CHECK(cyber::bridge::verify_bridge_seal(bt), "judge calibration seal self-consistent");
    fx->cal_sha = bt.calibration_sha256;

    cyber::storage::BridgeCalibrationRow cal;
    cal.bridge_id = bt.bridge_id;
    cal.tier = cyber::bridge::to_string(bt.tier);
    cal.geometry_kind = cyber::bridge::to_string(bt.geometry);
    cal.source_space_id = bt.src_model_id;
    cal.target_model_id = bt.dst_model_id;
    cal.d_src = static_cast<int64_t>(bt.d_src);
    cal.d_dst = static_cast<int64_t>(bt.d_dst);
    cal.n_anchors = static_cast<int64_t>(bt.anchor_count);
    cal.target_radius_mean = bt.envelope.target_rms;
    cal.calibration_sha256 = bt.calibration_sha256;
    cal.weights_json = cyber::bridge::serialize_bridge_json(bt);
    cal.created_ts_ns = static_cast<int64_t>(cyber::core::now_ns());
    CHECK(wal.upsert_bridge_calibration(cal, &err), "judge cal: " + err);

    fx->receipt = make_certified_receipt();
    CHECK(fx->receipt.verdict == "CERTIFIED", "judge fixture receipt CERTIFIED");

    cyber::storage::BridgeEvalReceiptRow row;
    row.bridge_cal_sha256 = fx->cal_sha;
    row.task_sha256 = std::string(64, 'b');
    row.task_class = "branching_search";
    row.control_id = "candidate";
    row.rmsnorm_ratio = fx->receipt.metrics.max_rms_ratio;
    row.ood_score = 0.14;
    row.ood_abstained = true;
    row.conservation_res = fx->receipt.metrics.max_invariant_drift;
    row.bus_bytes_q8 = 1024;
    row.latency_ms = fx->receipt.metrics.max_overhead_ms;
    row.gates_json = cyber::metrology::bridge_gates_json(fx->receipt);
    row.receipt_json = fx->receipt.canonical_json;
    row.receipt_sha256 = fx->receipt.receipt_sha256;
    row.verdict = fx->receipt.verdict;
    row.producer_plane = fx->receipt.producer_plane;
    row.judge_plane = fx->receipt.judge_plane;
    row.producer_agent = "bridge-exec";
    row.judge_agent = "metrology";
    row.ts_utc = "2026-12-23T00:00:00Z";
    row.ts_ns = 1000;
    CHECK(wal.append_bridge_eval_receipt(row, nullptr, &err), "judge eval row: " + err);

    cyber::storage::BridgeKvCheckpointRow kv;
    kv.host_model_sha256 = std::string(64, '1');
    kv.bridge_cal_sha256 = fx->cal_sha;
    kv.prefix_hash = cyber::core::sha256_hex("judge-prefix");
    kv.bos_pos_zero = true;
    kv.segment_count = 2;
    kv.cvec_sha256 = std::string(64, '3');
    kv.byte_size = 4096;
    kv.blob_path = (tmp.dir / "kv.bin").string();
    kv.created_ts_ns = 1000;
    CHECK(wal.put_bridge_kv_checkpoint(kv, nullptr, &err), "judge kv row: " + err);

    cyber::dag::GitHarnessDag dag;
    const auto root = dag.create_root(cyber::dag::GitHarnessMode::Talker, "PH0",
                                      cyber::dag::GitHarnessProvenance::System, "{}", 1);
    CHECK(root.ok, "judge dag root: " + root.status);
    const auto fork = dag.fork_branch(root.node_sha256, "h1", "PH1", 2);
    CHECK(fork.ok, "judge dag fork: " + fork.status);
    cyber::dag::GitHarnessMergeReceipt mr;
    mr.receipt_sha256 = cyber::core::sha256_hex("judge-merge-receipt");
    mr.producer_plane = "L4_LATENT_BUS";
    mr.judge_plane = "L5_TRUST_VERIFIER";
    mr.verdict = "VERIFIED";
    const std::vector<std::string> parents = {root.node_sha256, fork.node_sha256};
    const auto merge = dag.merge_branches(parents, mr, "PH2", 3);
    CHECK(merge.ok, "judge dag merge: " + merge.status);
    CHECK(dag.persist(wal, &err), "judge dag persist: " + err);
    return true;
}

cyber::metrology::BridgeJudgeConfig judge_config(const TempDir& tmp) {
    cyber::metrology::BridgeJudgeConfig cfg;
    cfg.db_path = tmp.db();
    cfg.judge_plane = "L5_TRUST_VERIFIER";
    cfg.gallery_max_ticks = 1000000;
    cfg.gallery_tick_ms = 1000;
    cfg.decode_ms = 10.0;
    return cfg;
}

void dump_judge(const cyber::metrology::BridgeJudgeReceipt& rep) {
    for (const auto& c : rep.checks) {
        if (c.status != "PASS") {
            std::cerr << "  judge " << c.status << " " << c.check_id << ": " << c.detail << "\n";
        }
    }
}

/* Worst status among checks whose id contains `needle` (MISSING when absent). */
std::string judge_status(const cyber::metrology::BridgeJudgeReceipt& rep,
                         const std::string& needle) {
    std::string worst = "MISSING";
    for (const auto& c : rep.checks) {
        if (c.check_id.find(needle) == std::string::npos) continue;
        if (c.status == "FAIL") return "FAIL";
        if (c.status == "NODATA" || worst == "MISSING") worst = c.status;
    }
    return worst;
}

bool has_fail_check(const cyber::metrology::BridgeJudgeReceipt& rep) {
    for (const auto& c : rep.checks) {
        if (c.status == "FAIL") return true;
    }
    return false;
}

bool test_independent_judge_clean_no_fail() {
    TempDir tmp("judgeclean");
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
    JudgeFixture fx;
    CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");

    const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
    dump_judge(rep);
    CHECK(!has_fail_check(rep), "clean WAL has no FAIL check: " + rep.verdict);
    CHECK(rep.verdict.rfind("NODATA:", 0) == 0,
          "clean WAL is honestly NODATA (precision tag is not persisted): " + rep.verdict);
    CHECK(judge_status(rep, "cal:judge-bridge:precision") == "NODATA",
          "precision tag is typed NODATA, never a fabricated FP32 claim");
    CHECK(rep.bridge_eval_rows == 1 && rep.kv_rows == 1 && rep.dag_nodes == 3 &&
              rep.calibration_rows == 1,
          "judge saw every table");
    CHECK(judge_status(rep, "cal:judge-bridge:seal_recompute") == "PASS",
          "calibration seal is independently re-derived from weights_json");
    CHECK(judge_status(rep, "cal:judge-bridge:radius_consistency") == "PASS",
          "calibration radius column matches the sealed envelope");
    CHECK(judge_status(rep, "cal:judge-bridge:gallery") == "PASS",
          "gallery watchdog runs on the real calibration row");
    CHECK(judge_status(rep, "bridge:row:1:tier") == "PASS",
          "tier is resolved from the calibration row");
    CHECK(judge_status(rep, "bridge:row:1:ood") == "PASS", "acted-on OOD abstention is PASS");
    CHECK(judge_status(rep, "bridge:row:1:metric_column:rmsnorm") == "PASS",
          "typed rmsnorm column equals the sealed receipt metric");
    CHECK(judge_status(rep, "kv:") == "PASS", "KV checkpoint rows pass");
    CHECK(rep.payload_sha256.size() == 64, "judge receipt sealed");
    CHECK(rep.canonical_json.find("\"verdict\":\"" + rep.verdict + "\"") != std::string::npos,
          "judge canonical JSON carries the verdict");
    CHECK(rep.db_sha256.size() == 64, "judge binds the database file");
    return true;
}

bool test_independent_judge_rejects_tamper_and_replay() {
    {
        TempDir tmp("judgetamper");
        std::string err;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
        JudgeFixture fx;
        CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");
        CHECK(raw_exec(tmp.db(),
                       "UPDATE bridge_eval_receipts SET latency_ms=99.0 WHERE ts_ns=1000;"),
              "typed column tamper");
        const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
        CHECK(rep.verdict == "FAIL", "typed tamper is FAIL: " + rep.verdict);
        CHECK(rep.rows_tampered >= 1, "tamper counted");
    }
    {
        TempDir tmp("judgepayload");
        std::string err;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
        JudgeFixture fx;
        CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");
        CHECK(raw_exec(tmp.db(),
                       "UPDATE bridge_eval_receipts SET payload_json=replace(payload_json,"
                       "'\"latency_ms\":0.1', '\"latency_ms\":0.2') WHERE ts_ns=1000;"),
              "payload tamper");
        const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
        CHECK(rep.verdict == "FAIL", "chain payload tamper is FAIL: " + rep.verdict);
    }
    {
        TempDir tmp("judgereplay");
        std::string err;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
        JudgeFixture fx;
        CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");
        cyber::storage::BridgeEvalReceiptRow replay;
        replay.bridge_cal_sha256 = fx.cal_sha;
        replay.task_sha256 = std::string(64, 'b');
        replay.task_class = "branching_search";
        replay.control_id = "candidate";
        replay.rmsnorm_ratio = fx.receipt.metrics.max_rms_ratio;
        replay.ood_score = 0.14;
        replay.ood_abstained = true;
        replay.conservation_res = fx.receipt.metrics.max_invariant_drift;
        replay.bus_bytes_q8 = 1024;
        replay.latency_ms = fx.receipt.metrics.max_overhead_ms;
        replay.gates_json = cyber::metrology::bridge_gates_json(fx.receipt);
        replay.receipt_json = fx.receipt.canonical_json; /* same producer seal */
        replay.receipt_sha256 = fx.receipt.receipt_sha256;
        replay.verdict = fx.receipt.verdict;
        replay.producer_plane = fx.receipt.producer_plane;
        replay.judge_plane = fx.receipt.judge_plane;
        replay.ts_utc = "2026-12-23T00:00:01Z";
        replay.ts_ns = 2000;
        CHECK(wal.append_bridge_eval_receipt(replay, nullptr, &err), "replay append: " + err);
        const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
        CHECK(rep.verdict == "FAIL", "replayed producer seal is FAIL: " + rep.verdict);
        CHECK(rep.rows_replayed >= 1, "replay counted");
    }
    return true;
}

bool test_independent_judge_rejects_dag_corruption() {
    {
        TempDir tmp("judgedagparent");
        std::string err;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
        JudgeFixture fx;
        CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");
        CHECK(raw_exec(tmp.db(), "UPDATE git_harness_nodes SET parent_sha256='" +
                                     std::string(64, 'f') + "' WHERE kind='merge';"),
              "dag invalid parent");
        const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
        CHECK(rep.verdict == "FAIL", "invalid DAG parent is FAIL: " + rep.verdict);
    }
    {
        TempDir tmp("judgedagmerge");
        std::string err;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
        JudgeFixture fx;
        CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");
        CHECK(raw_exec(tmp.db(),
                       "UPDATE git_harness_nodes SET payload_json=replace(payload_json,"
                       "'\"judge_plane\":\"L5_TRUST_VERIFIER\"',"
                       "'\"judge_plane\":\"L4_LATENT_BUS\"') WHERE kind='merge';"),
              "self-graded merge tamper");
        const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
        CHECK(rep.verdict == "FAIL", "self-graded merge is FAIL: " + rep.verdict);
    }
    {
        TempDir tmp("judgeplanes");
        std::string err;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
        JudgeFixture fx;
        CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");
        CHECK(raw_exec(tmp.db(),
                       "UPDATE bridge_eval_receipts SET judge_plane=producer_plane WHERE ts_ns=1000;"),
              "producer==judge tamper");
        const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
        CHECK(rep.verdict == "FAIL", "producer==judge row is FAIL: " + rep.verdict);
    }
    return true;
}

bool test_independent_judge_cutwires() {
    {
        /* Calibration weights tampered after sealing: the independently
         * recomputed seal must FAIL against the recorded calibration sha. */
        TempDir tmp("judgecalseal");
        std::string err;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
        JudgeFixture fx;
        CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");
        CHECK(raw_exec(tmp.db(),
                       R"(UPDATE bridge_calibrations SET weights_json=replace(weights_json,'"matrix":[','"matrix":[0.5,');)"),
              "calibration weights tamper");
        const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
        CHECK(rep.verdict == "FAIL", "tampered calibration is FAIL: " + rep.verdict);
        CHECK(judge_status(rep, ":seal_recompute") == "FAIL",
              "seal_recompute specifically FAILs on tampered weights");
    }
    {
        /* A measured OOD score that was never acted on (no abstention, no
         * persisted threshold) must be NODATA - it can never be a PASS. */
        TempDir tmp("judgeoodunacted");
        std::string err;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
        JudgeFixture fx;
        CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");
        const auto ood_receipt =
            make_certified_receipt("L4_LATENT_BUS", "L5_TRUST_VERIFIER", "ood-probe");
        cyber::storage::BridgeEvalReceiptRow row;
        row.bridge_cal_sha256 = fx.cal_sha;
        row.task_sha256 = std::string(64, 'e');
        row.task_class = "branching_search";
        row.control_id = "C1";
        row.rmsnorm_ratio = ood_receipt.metrics.max_rms_ratio;
        row.ood_score = 0.9;       /* measured ... */
        row.ood_abstained = false; /* ... but never acted on */
        row.conservation_res = ood_receipt.metrics.max_invariant_drift;
        row.bus_bytes_q8 = 1024;
        row.latency_ms = ood_receipt.metrics.max_overhead_ms;
        row.gates_json = cyber::metrology::bridge_gates_json(ood_receipt);
        row.receipt_json = ood_receipt.canonical_json;
        row.receipt_sha256 = ood_receipt.receipt_sha256;
        row.verdict = ood_receipt.verdict;
        row.producer_plane = ood_receipt.producer_plane;
        row.judge_plane = ood_receipt.judge_plane;
        row.ts_utc = "2026-12-23T00:00:02Z";
        row.ts_ns = 2000;
        CHECK(wal.append_bridge_eval_receipt(row, nullptr, &err), "ood row append: " + err);
        const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
        CHECK(judge_status(rep, "bridge:row:2:ood") == "NODATA",
              "unacted OOD score is NODATA, never PASS");
        CHECK(rep.verdict.rfind("NODATA:", 0) == 0,
              "unacted OOD keeps the judge verdict non-PASS: " + rep.verdict);
    }
    {
        /* Unmeasured bus bytes must be NODATA, not a 0-byte PASS. */
        TempDir tmp("judgebuszero");
        std::string err;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
        JudgeFixture fx;
        CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");
        CHECK(raw_exec(tmp.db(),
                       "UPDATE bridge_eval_receipts SET bus_bytes_q8=0 WHERE ts_ns=1000;"),
              "bus bytes zeroed");
        const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
        CHECK(judge_status(rep, "bridge:row:1:roofline_bus") == "NODATA",
              "unmeasured bus bytes are NODATA, never a 0-byte PASS");
    }
    {
        /* Typed column rewritten with a recomputed chain would still be caught
         * by the sealed-receipt metric cross-check. */
        TempDir tmp("judgemetriccol");
        std::string err;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(tmp.db(), false, &err), "open: " + err);
        JudgeFixture fx;
        CHECK(build_judge_fixture(wal, tmp, &fx), "fixture");
        CHECK(raw_exec(tmp.db(),
                       "UPDATE bridge_eval_receipts SET latency_ms=99.0 WHERE ts_ns=1000;"),
              "typed latency tamper");
        const auto rep = cyber::metrology::run_bridge_judge(judge_config(tmp));
        CHECK(judge_status(rep, "bridge:row:1:metric_column:latency") == "FAIL",
              "typed latency column mismatch is caught against the sealed receipt");
    }
    return true;
}

} // namespace

int main() {
    auto run = [](const char* name, bool (*fn)()) {
        if (fn()) {
            std::cout << "[PASS] " << name << "\n";
            ++g_pass;
        }
    };
    run("bridge_eval_receipt_chain_and_rows", test_bridge_eval_receipt_chain_and_rows);
    run("bridge_eval_chain_interop", test_bridge_eval_chain_interop);
    run("bridge_eval_receipt_tamper", test_bridge_eval_receipt_tamper);
    run("bridge_eval_receipt_provenance_rejections", test_bridge_eval_receipt_provenance_rejections);
    run("bridge_writer_hooks", test_bridge_writer_hooks);
    run("shared_bridge_backend", test_shared_bridge_backend);
    run("kv_checkpoint_chain", test_kv_checkpoint_chain);
    run("kv_checkpoint_tamper", test_kv_checkpoint_tamper);
    run("dag_create_fork_merge", test_dag_create_fork_merge);
    run("dag_merge_gates", test_dag_merge_gates);
    run("dag_abort_isolation_and_errors", test_dag_abort_isolation_and_errors);
    run("dag_deterministic_replay", test_dag_deterministic_replay);
    run("dag_wal_persistence_and_tamper", test_dag_wal_persistence_and_tamper);
    run("conversation_dag_mirror_default_inert", test_conversation_dag_mirror_default_inert);
    run("conversation_dag_mirror_turns_forks_abort",
        test_conversation_dag_mirror_turns_forks_abort);
    run("conversation_dag_mirror_backfill_and_env",
        test_conversation_dag_mirror_backfill_and_env);
    run("independent_judge_clean_no_fail", test_independent_judge_clean_no_fail);
    run("independent_judge_rejects_tamper_and_replay",
        test_independent_judge_rejects_tamper_and_replay);
    run("independent_judge_rejects_dag_corruption",
        test_independent_judge_rejects_dag_corruption);
    run("independent_judge_cutwires", test_independent_judge_cutwires);
    std::cout << "test_plan39_wal_dag: " << g_pass << " passed, " << g_fail << " failed\n";
    return g_fail == 0 ? 0 : 1;
}
