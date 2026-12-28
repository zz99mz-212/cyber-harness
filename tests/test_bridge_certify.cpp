#include "cyber/bridge_certify.hpp"
#include "cyber/bridge_judge.hpp"
#include "cyber/core.hpp"
#include "cyber/specialist_bridge.hpp"

#include <cmath>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void expect(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_failures;
    }
}

void test_specialist_read_side() {
    using namespace cyber::bridge;
    cyber::physics::HarmonicOscillator ho(2.0, 1.5);
    const auto enc = encode_physics_state(ho, {1.25, -0.5});
    expect(enc.ok, "encode_physics_state ok");
    expect(enc.lexical_anchor_block.find("[XBRIDGE_ANCHORS domain=physics]") != std::string::npos,
           "physics encoding has XBridge anchor block");
    expect(enc.lexical_anchor_block.find("1.25") != std::string::npos,
           "physics encoding preserves exact numeric value");
    expect(!enc.encoding_sha256.empty(), "physics encoding is SHA-256 sealed");

    auto bad_dim = encode_physics_state(ho, {1.0});
    expect(!bad_dim.ok && bad_dim.nodata_reason == "NODATA:state-dim-mismatch",
           "encode_physics_state rejects wrong dimension");

    cyber::kg::SheafCohomologyReport sr;
    sr.dim_h0 = 2;
    sr.dim_h1 = 1;
    sr.gap0 = 0.5;
    sr.gap1 = 0.25;
    sr.complex_error = 1e-14;
    const double cob[3] = {0.1, -0.2, 0.05};
    auto senc = encode_sheaf_state(sr, cob);
    expect(senc.ok && senc.descriptor.size() >= 11, "encode_sheaf_state ok");
    expect(senc.lexical_anchor_block.find("dim_h1=1") != std::string::npos,
           "sheaf encoding preserves exact dim_h1 anchor");
}

void test_physics_writeback_firewall() {
    using namespace cyber::bridge;

    /* Producer == Judge fails closed */
    PhysicsWritebackRequest same;
    same.producer_plane = "cognitive";
    same.judge_plane = "cognitive";
    same.proposed_state = {1.0, 0.0};
    auto v_same = verify_physics_writeback(same);
    expect(!v_same.accepted && v_same.reason == "RED:PRODUCER_IS_JUDGE",
           "physics writeback rejects producer == judge");

    /* Harmonic oscillator energy invariant: E = 0.5 * k * x^2 + 0.5 * m * v^2 = 1.0 */
    InvariantSpec energy;
    energy.name = "energy";
    energy.kind = InvariantSpec::Kind::Quadratic;
    energy.weights = {1.0, 1.0}; /* k=2, m=2 => 0.5*2=1.0 */
    energy.target_value = 1.0;
    energy.tolerance = 1e-12;

    /* Non-conservative step rejected when adaptive projection is OFF */
    PhysicsWritebackRequest no_proj;
    no_proj.producer_plane = "llm_leaf";
    no_proj.judge_plane = "physics_firewall";
    no_proj.proposed_state = {1.05, 0.2}; /* E = 1.1425 != 1.0 */
    no_proj.invariants = {energy};
    no_proj.enable_adaptive_projection = false;
    auto v_rej = verify_physics_writeback(no_proj);
    expect(!v_rej.accepted && v_rej.verdict == "REJECTED",
           "physics writeback rejects non-conservative step when projection OFF");

    /* Same drifted step projected back to drift <= 1e-12 when projection ON */
    PhysicsWritebackRequest with_proj = no_proj;
    with_proj.enable_adaptive_projection = true;
    auto v_proj = verify_physics_writeback(with_proj);
    expect(v_proj.accepted && v_proj.verdict == "PROJECTED_ACCEPTED",
           "physics writeback projects drifted step cleanly");
    expect(v_proj.post_projection_max_drift <= 1e-12,
           "physics post-projection drift <= 1e-12");
    expect(v_proj.certified_state.size() == 2, "certified_state populated");

    /* Excessive shift rejected */
    PhysicsWritebackRequest big_shift = with_proj;
    big_shift.proposed_state = {5.0, 5.0};
    big_shift.max_projection_shift = 0.5;
    auto v_big = verify_physics_writeback(big_shift);
    expect(!v_big.accepted && v_big.reason == "REJECTED:projection-shift-exceeded",
           "physics writeback rejects shift exceeding cap");

    /* Dimensional mismatch rejected */
    PhysicsWritebackRequest bad_dim;
    bad_dim.producer_plane = "llm_leaf";
    bad_dim.judge_plane = "physics_firewall";
    bad_dim.proposed_state = {1.0, 0.0};
    bad_dim.check_dimensions = true;
    bad_dim.dim_env["x"] = cyber::physics::kLengthSI;
    bad_dim.dim_env["t"] = cyber::physics::kTimeSI;
    bad_dim.dim_lhs = cyber::physics::si_symbol("x");
    bad_dim.dim_rhs = cyber::physics::si_symbol("t");
    auto v_dim = verify_physics_writeback(bad_dim);
    expect(!v_dim.accepted && v_dim.reason.find("NODATA:dim") == 0,
           "physics writeback rejects dimensional mismatch");
}

void test_math_writeback_firewall() {
    using namespace cyber::bridge;

    MathWritebackRequest ok_req;
    ok_req.producer_plane = "llm_leaf";
    ok_req.judge_plane = "math_firewall";
    ok_req.claim_id = "rational_sum";
    ok_req.claim_json = R"({"lhs":"3/4 + 1/2","rhs":"1.25"})";
    auto v_ok = verify_math_writeback(ok_req);
    expect(v_ok.accepted && v_ok.verdict == "PROOF_CERTIFIED",
           "math writeback certifies true exact rational equality");
    expect(v_ok.lhs_exact == "5/4" && v_ok.rhs_exact == "5/4",
           "math writeback normalizes exact rationals");
    expect(!v_ok.proof_cert.sha256.empty(), "math writeback carries SHA-bound proof cert");

    MathWritebackRequest bad_req = ok_req;
    bad_req.claim_json = R"({"lhs":"3/4 + 1/2","rhs":"1.3"})";
    auto v_bad = verify_math_writeback(bad_req);
    expect(!v_bad.accepted && v_bad.verdict == "REJECTED",
           "math writeback rejects false arithmetic");
    expect(!v_bad.counterexample_witness.empty(),
           "math writeback returns exact counterexample witness");

    MathWritebackRequest same_plane = ok_req;
    same_plane.judge_plane = same_plane.producer_plane;
    auto v_same = verify_math_writeback(same_plane);
    expect(!v_same.accepted && v_same.reason == "RED:PRODUCER_IS_JUDGE",
           "math writeback rejects producer == judge");

    MathWritebackRequest div0 = ok_req;
    div0.claim_json = R"({"lhs":"1/0","rhs":"0"})";
    auto v_div0 = verify_math_writeback(div0);
    expect(!v_div0.accepted && v_div0.verdict == "NODATA",
           "math writeback fails closed on division by zero");
}

void test_certify_bridge_gates() {
    using namespace cyber::metrology;

    std::vector<BridgeEvalSample> good(100);
    for (size_t i = 0; i < good.size(); ++i) {
        auto& s = good[i];
        s.id = "s" + std::to_string(i);
        s.correct_real          = (i < 80);
        s.correct_text_zero     = (i < 60);
        s.correct_text_summary  = (i < 70);
        s.correct_shuffled      = (i < 55);
        s.correct_raw_unaligned = (i < 50);
        s.confidence            = 0.80; /* exact calibration: acc=0.80, conf=0.80 => ECE=0 */
        s.pred_score            = 1.0;
        s.conformal_q           = 0.5;
        s.observed_score        = (i < 95) ? 1.2 : 2.0; /* 95% coverage >= 90% */
        s.rms_ratio             = 1.0;
        s.invariant_drift       = 1e-13;
        s.unverified_write_accepted = false;
        s.overhead_ms           = 0.25;
    }

    BridgeCertifyConfig cfg;
    cfg.bridge_id      = "br_v1";
    cfg.producer_plane = "cognitive";
    cfg.judge_plane    = "metrology";

    /* Reject producer == judge */
    BridgeCertifyConfig same_cfg = cfg;
    same_cfg.judge_plane = same_cfg.producer_plane;
    auto rec_same = certify_bridge(same_cfg, good);
    expect(rec_same.verdict == "RED:PRODUCER_IS_JUDGE",
           "certify_bridge rejects producer == judge");

    /* Valid passing receipt */
    auto rec_ok = certify_bridge(cfg, good);
    expect(rec_ok.verdict == "CERTIFIED", "certify_bridge certifies passing bridge");
    expect(rec_ok.matched_controls.size() == 4, "receipt records all 4 matched controls");
    expect(rec_ok.gates.size() == 7, "receipt records all 7 kill gates");
    expect(rec_ok.receipt_sha256.size() == 64 &&
               rec_ok.receipt_sha256 == cyber::core::sha256_hex(rec_ok.canonical_json),
           "receipt SHA-256 matches canonical sorted-key JSON");

    /* Smokescreen killed: real == shuffled */
    auto smoke = good;
    for (auto& s : smoke) s.correct_shuffled = s.correct_real;
    auto rec_smoke = certify_bridge(cfg, smoke);
    expect(rec_smoke.verdict == "REJECTED",
           "certify_bridge kills smokescreen when real == shuffled");
    bool g3_failed = false;
    for (const auto& g : rec_smoke.gates) {
        if (g.gate_id == "G3_DIFF_SENS" && !g.passed) g3_failed = true;
    }
    expect(g3_failed, "G3_DIFF_SENS specifically fails on smokescreen");

    /* Norm out-of-envelope kills G1_NORM */
    auto bad_norm = good;
    bad_norm[0].rms_ratio = 1.40;
    auto rec_norm = certify_bridge(cfg, bad_norm);
    expect(rec_norm.verdict == "REJECTED", "G1_NORM kills out-of-envelope RMS ratio");

    /* Unverified write kills G5_INVARIANT */
    auto bad_inv = good;
    bad_inv[0].unverified_write_accepted = true;
    auto rec_inv = certify_bridge(cfg, bad_inv);
    expect(rec_inv.verdict == "REJECTED", "G5_INVARIANT kills unverified write");

    /* Latency regression kills G7_ROOFLINE */
    auto bad_lat = good;
    bad_lat[0].overhead_ms = 2.5;
    auto rec_lat = certify_bridge(cfg, bad_lat);
    expect(rec_lat.verdict == "REJECTED", "G7_ROOFLINE kills > 1 ms overhead");
}

void test_independent_judge_receipt() {
    using namespace cyber::metrology;

    std::vector<BridgeEvalSample> good(100);
    for (size_t i = 0; i < good.size(); ++i) {
        auto& s = good[i];
        s.id = "s" + std::to_string(i);
        s.correct_real          = (i < 80);
        s.correct_text_zero     = (i < 60);
        s.correct_text_summary  = (i < 70);
        s.correct_shuffled      = (i < 55);
        s.correct_raw_unaligned = (i < 50);
        s.confidence            = 0.80;
        s.pred_score            = 1.0;
        s.conformal_q           = 0.5;
        s.observed_score        = (i < 95) ? 1.2 : 2.0;
        s.rms_ratio             = 1.0;
        s.invariant_drift       = 1e-13;
        s.unverified_write_accepted = false;
        s.overhead_ms           = 0.25;
    }
    BridgeCertifyConfig cfg;
    cfg.bridge_id      = "br_judge";
    cfg.producer_plane = "L4_LATENT_BUS";
    cfg.judge_plane    = "L5_TRUST_VERIFIER";
    const BridgeReceipt receipt = certify_bridge(cfg, good);
    expect(receipt.verdict == "CERTIFIED", "judge fixture receipt is CERTIFIED");

    /* The judge's canonicalization is idempotent on the producer's canonical JSON. */
    std::string canon;
    expect(canonicalize_json_object(receipt.canonical_json, &canon) && canon == receipt.canonical_json,
           "judge canonicalization reproduces the producer's canonical receipt");

    /* A sealed producer receipt passes the independent judge. */
    std::string claimed = receipt.canonical_json;
    claimed.pop_back();
    claimed += ",\"receipt_sha256\":\"" + receipt.receipt_sha256 + "\"}";
    BridgeJudgeConfig jcfg;
    jcfg.producer_receipt_json = claimed;
    BridgeJudgeReceipt judged = run_bridge_judge(jcfg);
    expect(judged.verdict == "PASS", "judge accepts a sealed producer receipt");
    expect(!judged.payload_sha256.empty() && judged.payload_sha256.size() == 64,
           "judge receipt is sealed");
    expect(judged.canonical_json.find(judged.payload_sha256) != std::string::npos,
           "judge canonical JSON carries its own seal");

    /* Tamper with the payload but keep the old claimed seal: FAIL. */
    std::string tampered = claimed;
    const std::string needle = "\"n_samples\":100";
    const size_t pos = tampered.find(needle);
    expect(pos != std::string::npos, "tamper needle present");
    tampered.replace(pos, needle.size(), "\"n_samples\":101");
    jcfg.producer_receipt_json = tampered;
    expect(run_bridge_judge(jcfg).verdict == "FAIL", "judge rejects a tampered receipt");

    /* Forged seal: FAIL. */
    std::string forged = claimed;
    const size_t seal_pos = forged.rfind(receipt.receipt_sha256);
    expect(seal_pos != std::string::npos, "seal present");
    forged.replace(seal_pos, 64, std::string(64, '0'));
    jcfg.producer_receipt_json = forged;
    expect(run_bridge_judge(jcfg).verdict == "FAIL", "judge rejects a forged seal");

    /* A self-graded producer receipt is FAIL even without a claimed seal. */
    BridgeCertifyConfig same_cfg = cfg;
    same_cfg.judge_plane = same_cfg.producer_plane;
    const BridgeReceipt self_graded = certify_bridge(same_cfg, good);
    expect(self_graded.verdict == "RED:PRODUCER_IS_JUDGE",
           "self-graded fixture is RED:PRODUCER_IS_JUDGE");
    BridgeJudgeConfig self_cfg;
    self_cfg.producer_receipt_json = self_graded.canonical_json;
    expect(run_bridge_judge(self_cfg).verdict == "FAIL",
           "judge rejects a self-graded producer receipt");

    /* The judge process must not be the producer. */
    BridgeJudgeConfig collision_cfg = jcfg;
    collision_cfg.producer_receipt_json = claimed;
    collision_cfg.judge_plane = cfg.producer_plane;
    expect(run_bridge_judge(collision_cfg).verdict == "FAIL",
           "judge plane equal to the producer plane is rejected");
}

} // namespace

int main() {
    test_specialist_read_side();
    test_physics_writeback_firewall();
    test_math_writeback_firewall();
    test_certify_bridge_gates();
    test_independent_judge_receipt();
    if (g_failures != 0) {
        std::fprintf(stderr, "test_bridge_certify: %d failure(s)\n", g_failures);
        return 1;
    }
    std::puts("test_bridge_certify: ALL PASSED");
    return 0;
}
