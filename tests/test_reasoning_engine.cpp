#include "cyber/reason/reasoning_engine.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

using namespace cyber::reason;

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool cond, const char* msg, int line) {
  ++g_checks;
  if (!cond) {
    std::fprintf(stderr, "FAIL line %d: %s\n", line, msg);
    ++g_failures;
  }
}

void check_near(double actual, double expected, double tol, const char* msg,
                int line) {
  ++g_checks;
  if (!std::isfinite(actual) || std::fabs(actual - expected) > tol) {
    std::fprintf(stderr, "FAIL line %d: %s (actual=%.6f expected=%.6f)\n",
                 line, msg, actual, expected);
    ++g_failures;
  }
}

#define CHECK(c) check((c), #c, __LINE__)
#define CHECK_NEAR(a, e, t) check_near((a), (e), (t), #a " ~= " #e, __LINE__)

void test_multihop_deduce_and_knobs() {
  ReasoningGraph g;
  g.add_named_edge("A", "B", "causes", 900000, "model.cfg", 10);
  g.add_named_edge("B", "C", "causes", 800000, "model.cfg", 11);
  g.add_named_edge("C", "D", "causes", 950000, "model.cfg", 12);
  // Cycle edge D -> A must not infinite-loop.
  g.add_named_edge("D", "A", "causes", 900000, "model.cfg", 13);

  // Differential: hop budget 1 vs 3 moves reachable answer & hop count.
  g.set_hop_budget(1);
  const ReasonClaim c1 = g.deduce("A", "causes");
  CHECK(c1.status == ReasonStatus::Ok);
  CHECK(c1.hops == 1);
  CHECK(c1.answer == "B");
  CHECK(c1.confidence_ppm == 900000);
  CHECK(g.verify_certificate(c1).valid);

  // With hop budget 3 and high decay, multi-hop path is reachable and valid.
  g.set_hop_budget(3);
  g.set_decay_ppm(950000);
  const ReasonClaim p3 = g.explain_path("A", "D");
  CHECK(p3.status == ReasonStatus::Ok);
  CHECK(p3.hops == 3);
  CHECK(p3.answer == "D");
  CHECK(p3.citation.find("model.cfg:L10") != std::string::npos);
  CHECK(p3.citation.find("model.cfg:L12") != std::string::npos);
  CHECK(g.verify_certificate(p3).valid);

  // Differential: lowering decay_ppm moves path confidence down monotonically.
  g.set_decay_ppm(500000);
  const ReasonClaim p3_low = g.explain_path("A", "D");
  CHECK(p3_low.status == ReasonStatus::Ok);
  CHECK(p3_low.confidence_ppm < p3.confidence_ppm);
  CHECK(g.verify_certificate(p3_low).valid);

  const std::string compact = render_compact_derivation(c1);
  CHECK(compact.find("[DEDUCTION]") != std::string::npos);
}

void test_bitemporal_pruning() {
  ReasoningGraph g;
  g.add_named_edge("router_east", "db_primary", "routes_to", 950000,
                   "topo.log", 4, false, false, 100, 200, false);
  g.add_named_edge("router_east", "db_replica", "routes_to", 900000,
                   "topo.log", 5, false, false, 201, 0, true);

  // At t=150, db_primary (higher confidence) wins.
  const ReasonClaim at150 = g.deduce("router_east", "routes_to", 150);
  CHECK(at150.status == ReasonStatus::Ok);
  CHECK(at150.answer == "db_primary");
  CHECK(at150.temporal_pruned == true);
  CHECK(g.verify_certificate(at150).valid);

  // At t=250, db_primary is expired so db_replica wins.
  const ReasonClaim at250 = g.deduce("router_east", "routes_to", 250);
  CHECK(at250.status == ReasonStatus::Ok);
  CHECK(at250.answer == "db_replica");
  CHECK(at250.temporal_pruned == true);
  CHECK(g.verify_certificate(at250).valid);

  // Verify expired claim against t=250 fails closed.
  CHECK(!g.verify_certificate(at150, 250).valid);
  CHECK(g.verify_certificate(at150, 250).code == "expired-edge");

  // At t=50, both edges are outside validity window -> Refused.
  const ReasonClaim at50 = g.deduce("router_east", "routes_to", 50);
  CHECK(at50.status == ReasonStatus::Refused);
  CHECK(at50.temporal_pruned == true);
}

void test_abduction_multihop() {
  ReasoningGraph g;
  g.set_decay_ppm(900000);
  g.add_named_edge("disk_full", "wal_stall", "causes", 980000, "inc.log", 1);
  g.add_named_edge("wal_stall", "commit_timeout", "causes", 950000, "inc.log", 2);
  g.add_named_edge("commit_timeout", "checkout_503", "causes", 960000, "inc.log", 3);
  // Secondary weaker root cause.
  g.add_named_edge("dns_jitter", "checkout_503", "causes", 400000, "inc.log", 9);

  const ReasonClaim ab = g.abduct("checkout_503");
  CHECK(ab.status == ReasonStatus::Ok);
  CHECK(ab.answer == "disk_full");
  CHECK(ab.hops == 3);
  CHECK(ab.chain.size() == 3);
  CHECK(ab.chain.front().from_name == "disk_full");
  CHECK(ab.chain.back().to_name == "checkout_503");
  CHECK(ab.citation.find("inc.log:L1") != std::string::npos);
  CHECK(ab.citation.find("inc.log:L3") != std::string::npos);
  CHECK(!ab.notes.empty());  // Alternative cause recorded.
  CHECK(g.verify_certificate(ab).valid);
  CHECK(render_compact_derivation(ab).find("[ABDUCTION]") != std::string::npos);
}

void test_do_calculus_differential() {
  // Classic confounded DAG: Z -> X (1.0), Z -> Y (2.0), X -> Y (0.5), u_Z=10.
  ReasoningGraph g;
  g.add_node("Z", NodeKind::Variable);
  g.add_node("X", NodeKind::Variable);
  g.add_node("Y", NodeKind::Variable);
  g.set_node_value("Z", 10.0);
  g.add_named_edge("Z", "X", "causes", 1000000, "dag.scm", 1, false, false, 0, 0, true, 1.0);
  g.add_named_edge("Z", "Y", "causes", 1000000, "dag.scm", 2, false, false, 0, 0, true, 2.0);
  g.add_named_edge("X", "Y", "causes", 1000000, "dag.scm", 3, false, false, 0, 0, true, 0.5);

  const ReasonClaim iv = g.do_intervene("X", 12.0, "Y");
  CHECK(iv.status == ReasonStatus::Ok);
  CHECK_NEAR(iv.observational_value, 28.0, 1e-6);
  CHECK_NEAR(iv.interventional_value, 26.0, 1e-6);
  CHECK_NEAR(iv.differential, -2.0, 1e-6);
  CHECK(std::fabs(iv.differential) > 1.0);
  CHECK(g.verify_certificate(iv).valid);
  CHECK(render_compact_derivation(iv).find("[INTERVENTION]") != std::string::npos);

  // Unconfounded DAG: X -> Y (0.5) => obs == do, differential == 0.
  ReasoningGraph clean;
  clean.add_named_edge("X", "Y", "causes", 1000000, "clean.scm", 1, false, false, 0, 0, true, 0.5);
  const ReasonClaim iv_clean = clean.do_intervene("X", 4.0, "Y");
  CHECK(iv_clean.status == ReasonStatus::Ok);
  CHECK_NEAR(iv_clean.observational_value, 2.0, 1e-6);
  CHECK_NEAR(iv_clean.interventional_value, 2.0, 1e-6);
  CHECK_NEAR(iv_clean.differential, 0.0, 1e-9);
  CHECK(g.verify_certificate(iv_clean).code != "ok");  // Wrong graph!
  CHECK(clean.verify_certificate(iv_clean).valid);

  // Reverse causation: Y -> X (1.0) => obs moves, do stays at 0.
  ReasoningGraph rev;
  rev.add_named_edge("Y", "X", "causes", 1000000, "rev.scm", 1, false, false, 0, 0, true, 1.0);
  const ReasonClaim iv_rev = rev.do_intervene("X", 4.0, "Y");
  CHECK(iv_rev.status == ReasonStatus::Ok);
  CHECK_NEAR(iv_rev.observational_value, 2.0, 1e-6);
  CHECK_NEAR(iv_rev.interventional_value, 0.0, 1e-6);
  CHECK_NEAR(iv_rev.differential, -2.0, 1e-6);

  // Cycle refusal.
  ReasoningGraph cyc;
  cyc.add_named_edge("X", "Y", "causes");
  cyc.add_named_edge("Y", "X", "causes");
  CHECK(cyc.do_intervene("X", 1.0, "Y").status == ReasonStatus::Refused);
}

void test_counterfactual_three_step() {
  ReasoningGraph g;
  g.add_named_edge("X", "M", "causes", 1000000, "scm.txt", 1, false, false, 0, 0, true, 1.0);
  g.add_named_edge("M", "Y", "causes", 1000000, "scm.txt", 2, false, false, 0, 0, true, 2.0);

  // Observed factual world: X=1, M=3 (so U_M=2), Y=10 (so U_Y=4).
  // Under do(X=5): M = 5+2 = 7, Y = 2*7 + 4 = 18.
  const std::vector<ObservedFact> obs = {{"X", 1.0}, {"M", 3.0}, {"Y", 10.0}};
  const ReasonClaim cf = g.counterfactual_eval(obs, "X", 5.0, "Y");
  CHECK(cf.status == ReasonStatus::Ok);
  CHECK_NEAR(cf.observational_value, 10.0, 1e-6);
  CHECK_NEAR(cf.interventional_value, 10.0, 1e-6);  // Without abduction: 2*5 = 10.
  CHECK_NEAR(cf.counterfactual_value, 18.0, 1e-6);  // With abduction: 2*(5+2)+4 = 18.
  CHECK_NEAR(cf.differential, 8.0, 1e-6);
  CHECK(g.verify_certificate(cf).valid);
  CHECK(render_compact_derivation(cf).find("[COUNTERFACTUAL]") != std::string::npos);
}

void test_defeasible_inheritance() {
  ReasoningGraph g;
  g.add_named_edge("penguin", "bird", "is_a", 1000000, "tax.kb", 1);
  g.add_named_edge("sparrow", "bird", "is_a", 1000000, "tax.kb", 2);
  g.add_named_edge("bird", "animal", "is_a", 1000000, "tax.kb", 3);
  g.add_named_edge("bird", "fly", "can", 950000, "tax.kb", 4, true);
  g.add_named_edge("penguin", "fly", "cannot", 1000000, "tax.kb", 5, false, false, 0, 0, true, 1.0, -1);
  g.add_named_edge("animal", "breathe", "can", 1000000, "tax.kb", 6, true);
  // General exception overridden by more specific default.
  g.add_named_edge("animal", "sing", "cannot", 800000, "tax.kb", 7, false, false, 0, 0, true, 1.0, -1);
  g.add_named_edge("bird", "sing", "can", 900000, "tax.kb", 8, true);

  const ReasonClaim p_fly = g.inherit_defeasible("penguin", "fly");
  CHECK(p_fly.status == ReasonStatus::Ok);
  CHECK(p_fly.answer == "false");
  CHECK(p_fly.defeasible_applied == true);
  CHECK(g.verify_certificate(p_fly).valid);
  CHECK(render_compact_derivation(p_fly).find("[OVERRIDE]") != std::string::npos);

  const ReasonClaim s_fly = g.inherit_defeasible("sparrow", "fly");
  CHECK(s_fly.status == ReasonStatus::Ok);
  CHECK(s_fly.answer == "true");
  CHECK(g.verify_certificate(s_fly).valid);

  const ReasonClaim p_breathe = g.inherit_defeasible("penguin", "breathe");
  CHECK(p_breathe.status == ReasonStatus::Ok);
  CHECK(p_breathe.answer == "true");

  const ReasonClaim s_sing = g.inherit_defeasible("sparrow", "sing");
  CHECK(s_sing.status == ReasonStatus::Ok);
  CHECK(s_sing.answer == "true");
  CHECK(s_sing.defeasible_applied == true);

  // Equal-specificity conflict.
  g.add_named_edge("platypus", "swim", "can", 900000, "tax.kb", 10, true);
  g.add_named_edge("platypus", "swim", "cannot", 900000, "tax.kb", 11, false, false, 0, 0, true, 1.0, -1);
  const ReasonClaim c = g.inherit_defeasible("platypus", "swim");
  CHECK(c.status == ReasonStatus::Conflict);
}

void test_analogy_and_batch_deduce() {
  ReasoningGraph g;
  g.add_named_edge("auth_svc", "token_store", "depends_on", 950000, "arch.kb", 1);
  g.add_named_edge("auth_svc", "audit_log", "writes_to", 900000, "arch.kb", 2);
  g.add_named_edge("billing_svc", "ledger_db", "depends_on", 920000, "arch.kb", 3);
  g.add_named_edge("billing_svc", "metrics_sink", "writes_to", 850000, "arch.kb", 4);

  const ReasonClaim an = g.analogy_transfer("auth_svc", "token_store", "billing_svc");
  CHECK(an.status == ReasonStatus::Ok);
  CHECK(an.answer == "ledger_db");
  CHECK(g.verify_certificate(an).valid);

  const ReasonClaim unk = g.analogy_transfer("auth_svc", "ledger_db", "billing_svc");
  CHECK(unk.status == ReasonStatus::Unknown);

  const auto batch = g.batch_deduce("depends_on", {"auth_svc", "billing_svc", "missing"});
  CHECK(batch.size() == 3);
  CHECK(batch[0].answer == "token_store");
  CHECK(batch[1].answer == "ledger_db");
  CHECK(batch[2].status == ReasonStatus::Unknown);
}

void test_certificate_tamper_rejection() {
  ReasoningGraph g;
  g.add_named_edge("n1", "n2", "causes", 900000, "src.cpp", 10);
  g.add_named_edge("n2", "n3", "causes", 800000, "src.cpp", 20);
  const ReasonClaim valid = g.explain_path("n1", "n3");
  CHECK(valid.status == ReasonStatus::Ok);
  CHECK(valid.hops == 2);
  CHECK(valid.answer == "n3");
  CHECK(g.verify_certificate(valid).valid);

  // Single-field tamper without recomputing SHA.
  {
    ReasonClaim t = valid;
    t.answer = "forged_node";
    CHECK(!g.verify_certificate(t).valid);
    CHECK(g.verify_certificate(t).code == "digest-mismatch");
  }
  {
    ReasonClaim t = valid;
    t.confidence_ppm += 1;
    CHECK(!g.verify_certificate(t).valid);
    CHECK(g.verify_certificate(t).code == "digest-mismatch");
  }
  // Forged SHA recomputation tests (attacker re-signs tampered claim).
  {
    ReasonClaim t = valid;
    t.chain[0].source = "evil.cpp";
    t.cert_sha256 = compute_claim_cert_sha256(t);
    const VerifyResult vr = g.verify_certificate(t);
    CHECK(!vr.valid);
    CHECK(vr.code == "source-mismatch");
  }
  {
    ReasonClaim t = valid;
    t.chain[0].line = 999;
    t.cert_sha256 = compute_claim_cert_sha256(t);
    const VerifyResult vr = g.verify_certificate(t);
    CHECK(!vr.valid);
    CHECK(vr.code == "line-mismatch");
  }
  {
    ReasonClaim t = valid;
    t.chain[0].confidence_ppm = 999999;
    t.cert_sha256 = compute_claim_cert_sha256(t);
    const VerifyResult vr = g.verify_certificate(t);
    CHECK(!vr.valid);
    CHECK(vr.code == "confidence-mismatch");
  }
  {
    ReasonClaim t = valid;
    t.answer = "n2";
    t.cert_sha256 = compute_claim_cert_sha256(t);
    const VerifyResult vr = g.verify_certificate(t);
    CHECK(!vr.valid);
    CHECK(vr.code == "terminal-mismatch");
  }
  {
    ReasonClaim t = valid;
    t.confidence_ppm = 1000000;
    t.cert_sha256 = compute_claim_cert_sha256(t);
    const VerifyResult vr = g.verify_certificate(t);
    CHECK(!vr.valid);
    CHECK(vr.code == "confidence-mismatch");
  }
}

void test_delta_and_serialization_roundtrip() {
  uint64_t orig_digest = 0;
  std::string orig_sha;
  std::string text_blob;
  std::vector<uint8_t> bin_blob;

  {
    auto g = std::make_unique<ReasoningGraph>();
    const int32_t a = g->add_node("alpha", NodeKind::Entity);
    const int32_t b = g->add_node("beta", NodeKind::Entity);
    const int32_t c = g->add_node("gamma", NodeKind::Entity);
    g->set_node_value(a, 3.5);
    g->add_edge(a, b, "causes", 900000, "a.kb", 1, true, false, 10, 50, false, 2.0);
    g->set_structural_eq(b, 1.0, {{a, 2.5}});

    const uint64_t d0 = g->digest_u64();
    const std::string s0 = g->snapshot_sha256();
    CHECK(s0.size() == 64u);

    // Abort discards staged edits.
    CHECK(g->delta_begin());
    CHECK(g->delta_edge(DeltaOp::AddOrUpdate, b, c, "causes", 800000, "b.kb", 2));
    g->delta_abort();
    CHECK(g->digest_u64() == d0);
    CHECK(g->live_edge_count() == 1);

    // Commit applies edit, increments segment, changes digest & SHA-256.
    CHECK(g->delta_begin());
    CHECK(g->delta_edge(DeltaOp::AddOrUpdate, b, c, "causes", 800000, "b.kb", 2));
    const DeltaResult dr = g->delta_commit();
    CHECK(dr.ok && dr.applied == 1 && dr.segment == 1);
    CHECK(g->digest_u64() != d0);
    CHECK(g->snapshot_sha256() != s0);

    // No-op commit does not bump segment.
    CHECK(g->delta_begin());
    CHECK(g->delta_edge(DeltaOp::AddOrUpdate, b, c, "causes", 800000, "b.kb", 2));
    const DeltaResult dr2 = g->delta_commit();
    CHECK(dr2.ok && dr2.noops == 1 && dr2.segment == 1);

    // Retract edge.
    CHECK(g->delta_begin());
    CHECK(g->delta_edge(DeltaOp::Retract, b, c, "causes"));
    const DeltaResult dr3 = g->delta_commit();
    CHECK(dr3.ok && dr3.retracted == 1 && dr3.segment == 2);
    CHECK(g->live_edge_count() == 1);

    // Re-add edge before serialization.
    CHECK(g->delta_begin());
    CHECK(g->delta_edge(DeltaOp::AddOrUpdate, b, c, "causes", 850000, "b.kb", 3));
    CHECK(g->delta_commit().ok);

    AbiConflict cf;
    cf.symbol = "PROTO_VER";
    cf.relation = "abi_constant";
    cf.value_a = "1";
    cf.source_a = "a.h";
    cf.line_a = 4;
    cf.value_b = "2";
    cf.source_b = "b.h";
    cf.line_b = 7;
    cf.detail = "mismatch";
    g->add_conflict(cf);

    orig_digest = g->digest_u64();
    orig_sha = g->snapshot_sha256();
    text_blob = g->serialize();
    bin_blob = g->serialize_binary();
    // Original object destroyed on scope exit!
  }

  ReasoningGraph from_text;
  std::string err;
  CHECK(ReasoningGraph::deserialize(text_blob, &from_text, &err));
  CHECK(from_text.digest_u64() == orig_digest);
  CHECK(from_text.snapshot_sha256() == orig_sha);
  CHECK(from_text.conflicts().size() == 1);
  CHECK(from_text.deduce("alpha", "causes", 25).status == ReasonStatus::Ok);

  ReasoningGraph from_bin;
  CHECK(ReasoningGraph::deserialize_binary(bin_blob, &from_bin, &err));
  CHECK(from_bin.digest_u64() == orig_digest);
  CHECK(from_bin.snapshot_sha256() == orig_sha);
  CHECK(from_bin.conflicts().size() == 1);

  // Single-bit corruption in binary payload must fail closed.
  auto bad_bin = bin_blob;
  bad_bin[10] ^= 0x01u;
  ReasoningGraph corrupted;
  CHECK(!ReasoningGraph::deserialize_binary(bad_bin, &corrupted, &err));
  CHECK(err == "sha256-mismatch");
}

void test_nl_context_extraction() {
  ReasoningGraph g;
  const char* prose =
      "NOTE: HTTP API SLA UTC.\n"
      "edge_gateway routes to auth_cluster [t_valid: 1..100] [conf: 0.90]\n"
      "edge_gateway routes to v2_auth_cluster [t_valid: 101..open] [conf: 0.95]\n"
      "auth_cluster routes to ledger_store [t_valid: 1..open]\n"
      "v2_auth_cluster routes to ledger_store [t_valid: 101..open]\n"
      "ledger_store is owned by finance_team.\n"
      "memory_leak caused worker_crash.\n"
      "worker_crash triggered queue_backlog.\n"
      "emergency_rule overrides default_throttle.\n";

  const size_t n = g.ingest_nl_context(prose, 150, "runbook.md");
  CHECK(n >= 8);
  CHECK(!g.has_node("NOTE"));
  CHECK(!g.has_node("HTTP"));

  // Differential over query_time!
  const ReasonClaim r50 = g.explain_path("edge_gateway", "ledger_store", 50);
  CHECK(r50.status == ReasonStatus::Ok);
  CHECK(r50.chain.size() == 2);
  CHECK(r50.chain[0].to_name == "auth_cluster");

  const ReasonClaim r150 = g.explain_path("edge_gateway", "ledger_store", 150);
  CHECK(r150.status == ReasonStatus::Ok);
  CHECK(r150.chain.size() == 2);
  CHECK(r150.chain[0].to_name == "v2_auth_cluster");

  // Reverse abduction on NL causal chain.
  const ReasonClaim root = g.abduct("queue_backlog");
  CHECK(root.status == ReasonStatus::Ok);
  CHECK(root.answer == "memory_leak");
  CHECK(g.verify_certificate(root).valid);
}

void test_multifile_12_file_cpp_repo() {
  const std::vector<SourceFileEntry> files = {
      {"include/abi.hpp",
       "#pragma once\n"
       "#define HARNESS_ABI_VERSION 3\n"
       "constexpr int kMaxChannels = 16;\n"
       "struct PacketHeader {\n"
       "  uint32_t magic;\n"
       "  uint32_t version;\n"
       "  uint64_t payload_len;\n"
       "};\n"},
      {"include/types.hpp",
       "#pragma once\n"
       "#include \"abi.hpp\"\n"
       "using ChannelId = uint32_t;\n"
       "typedef uint64_t SequenceNo;\n"
       "struct BaseHandler {\n"
       "  virtual void dispatch() {}\n"
       "};\n"},
      {"include/router.hpp",
       "#pragma once\n"
       "#include \"types.hpp\"\n"
       "class PacketRouter : public BaseHandler {\n"
       "  void dispatch() override {\n"
       "    validate_header();\n"
       "  }\n"
       "};\n"},
      {"src/ingress.cpp",
       "#include \"router.hpp\"\n"
       "void handle_ingress() {\n"
       "  parse_frame();\n"
       "  PacketRouter::dispatch();\n"
       "}\n"},
      {"src/parser.cpp",
       "#include \"abi.hpp\"\n"
       "void parse_frame() {\n"
       "  decode_magic();\n"
       "}\n"},
      {"src/validator.cpp",
       "#include \"abi.hpp\"\n"
       "static_assert(HARNESS_ABI_VERSION == 2, \"stale abi\");\n"
       "void validate_header() {\n"
       "  verify_crc();\n"
       "}\n"},
      {"src/crc.cpp",
       "void verify_crc() {\n"
       "  crc32_step();\n"
       "}\n"},
      {"src/legacy_plugin.cpp",
       "#define HARNESS_ABI_VERSION 2\n"
       "struct PacketHeader {\n"
       "  uint32_t magic;\n"
       "  uint16_t version;\n"
       "  uint64_t payload_len;\n"
       "  uint8_t flags;\n"
       "};\n"},
      {"src/sink.cpp",
       "#include \"types.hpp\"\n"
       "void commit_packet() {\n"
       "  write_ring();\n"
       "}\n"},
      {"src/dead_code_a.cpp",
       "void unused_helper_alpha() {\n"
       "  unused_helper_beta();\n"
       "}\n"},
      {"src/dead_code_b.cpp",
       "void unused_helper_beta() {\n"
       "  noop_sink();\n"
       "}\n"},
      {"src/metrics.cpp",
       "#include \"abi.hpp\"\n"
       "void emit_counter() {\n"
       "  record_sample();\n"
       "}\n"},
  };

  const ReasoningGraph g = ReasoningGraph::build_from_multifile_sources(files);
  CHECK(g.node_count() >= 25);
  CHECK(g.live_edge_count() >= 25);

  // Cross-file include path trace.
  const ReasonClaim inc = g.explain_path("src/ingress.cpp", "include/abi.hpp");
  CHECK(inc.status == ReasonStatus::Ok);
  CHECK(inc.hops == 3);
  CHECK(g.verify_certificate(inc).valid);

  // Cross-file call path trace ignoring dead-code distractors:
  // handle_ingress -> PacketRouter::dispatch -> validate_header -> verify_crc (3 hops).
  const ReasonClaim call = g.explain_path("handle_ingress", "verify_crc");
  CHECK(call.status == ReasonStatus::Ok);
  CHECK(call.hops == 3);
  CHECK(call.chain.size() == 3);
  CHECK(call.chain[0].to_name == "PacketRouter::dispatch");
  CHECK(call.chain[1].to_name == "validate_header");
  CHECK(call.chain[2].to_name == "verify_crc");
  CHECK(g.verify_certificate(call).valid);

  // Automatic ABI conflict detection across 12 files!
  bool found_abi_const = false;
  bool found_field_type = false;
  bool found_struct_layout = false;
  bool found_assert_mismatch = false;
  for (const AbiConflict& c : g.conflicts()) {
    if (c.symbol == "HARNESS_ABI_VERSION" && c.relation == "abi_constant") {
      found_abi_const = true;
    } else if (c.symbol == "PacketHeader::version" &&
               c.relation == "declares_field") {
      found_field_type = true;
    } else if (c.symbol == "PacketHeader" && c.relation == "defines_type") {
      found_struct_layout = true;
    } else if (c.symbol == "HARNESS_ABI_VERSION" && c.relation == "asserts") {
      found_assert_mismatch = true;
    }
  }
  CHECK(found_abi_const);
  CHECK(found_field_type);
  CHECK(found_struct_layout);
  CHECK(found_assert_mismatch);
}

}  // namespace

int main() {
  test_multihop_deduce_and_knobs();
  test_bitemporal_pruning();
  test_abduction_multihop();
  test_do_calculus_differential();
  test_counterfactual_three_step();
  test_defeasible_inheritance();
  test_analogy_and_batch_deduce();
  test_certificate_tamper_rejection();
  test_delta_and_serialization_roundtrip();
  test_nl_context_extraction();
  test_multifile_12_file_cpp_repo();

  std::printf("reasoning_engine tests: %d checks, %d failures\n",
              g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
