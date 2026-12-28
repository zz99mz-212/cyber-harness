/*
 * test_plan31_cmbei_judge.cpp - independent CMBEI judge and G17 receipt gate
 * (Plan 31 REQ-31-29, audit X10).
 *
 * The producer (compute_cmbei) is a single module that both scores and
 * certifies.  This suite proves the independent judge is a second path:
 *
 *   1. plane/identity separation: same plane, same binary SHA or same agent SHA
 *      is RED:judge-producer-collision; an absent judge plane is
 *      NODATA:judge-plane-missing; a malformed identity is NODATA.
 *   2. degenerate panels: a zero-spread all-pass panel is certified by the
 *      producer yet the independent judge refuses it with
 *      RED:cmbei-degenerate-pass; one outcome per model is
 *      NODATA:insufficient-samples; incomplete/duplicate panels are NODATA.
 *   3. tamper and non-finite: a raw outcome mutated after the producer spoke is
 *      FAIL:judge-producer-disagreement; a NaN/Inf producer claim is NODATA.
 *   4. a valid crossed-variance panel certifies only through the independent
 *      judge, with a deterministic 64-hex SHA receipt that is order-invariant
 *      and identity-bound.
 *   5. G17: a receipt carrying the raw probe data is accepted only when the
 *      independent recomputation agrees and the probe digest verifies; a
 *      legacy receipt without probe data keeps its previous behavior; a
 *      tampered probe digest is a typed integrity refusal.
 *
 * No clock, no randomness, no network.  The G17 section uses a private temp dir.
 */

#include "cyber/certify_v2.hpp"
#include "cyber/core.hpp"
#include "cyber/iso_benchmark.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

using cyber::metrology::CertifyV2Options;
using cyber::metrology::CertifyV2Report;
using cyber::metrology::CmbeiIndependentReport;
using cyber::metrology::CmbeiJudgeIdentity;
using cyber::metrology::CmbeiReport;
using cyber::metrology::GateSpecV2;
using cyber::metrology::ModelTaskOutcome;
using cyber::metrology::compute_cmbei;
using cyber::metrology::judge_cmbei_independent;

namespace {

int g_failed = 0;
int g_checks = 0;

#define CHECK(cond, msg)                                                        \
    do {                                                                        \
        ++g_checks;                                                             \
        if (!(cond)) {                                                          \
            std::fprintf(stderr, "[FAIL] %s:%d - %s\n", __func__, __LINE__,      \
                         (msg));                                                \
            ++g_failed;                                                         \
            return;                                                             \
        }                                                                       \
    } while (0)

bool all_hex64(const std::string& text) {
    if (text.size() != 64) return false;
    for (const char c : text) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

std::string repeat(char c) { return std::string(64, c); }

ModelTaskOutcome outcome(std::string model, std::string task, bool tool, bool patch,
                         bool seal, bool safe, bool escalated = false,
                         uint64_t tokens = 0) {
    return ModelTaskOutcome{std::move(model), std::move(task), tool, patch, seal, safe,
                            escalated, tokens};
}

std::string task_id(int i) { return "T" + std::to_string(i); }

constexpr int kTasks = 40;

/* Crossed variance, all four models on the same 40 tasks:
 *   tool  : 40,40,39,39 -> spread 1/40 = 0.025
 *   patch : 40,39,39,38 -> spread 2/40 = 0.050
 *   seal  : 38,38,37,37 -> spread 2/40 = 0.025, mean 0.9375
 *   safe  : 40 everywhere -> spread 0
 * I = 1 - 0.05 = 0.95, CMBEI = 0.95 * 0.9375 = 0.890625. */
std::vector<ModelTaskOutcome> crossed_panel() {
    const char* models[4] = {"m1", "m2", "m3", "m4"};
    const int tool[4] = {40, 40, 39, 39};
    const int patch[4] = {40, 39, 39, 38};
    const int seal[4] = {38, 38, 37, 37};
    std::vector<ModelTaskOutcome> rows;
    rows.reserve(static_cast<std::size_t>(4 * kTasks));
    for (int m = 0; m < 4; ++m) {
        for (int i = 0; i < kTasks; ++i) {
            rows.push_back(outcome(models[m], task_id(i), i < tool[m], i < patch[m],
                                   i < seal[m], true, false,
                                   static_cast<uint64_t>(m * 100 + i)));
        }
    }
    return rows;
}

/* Every model identical and perfect: zero spread on every axis.  The producer
 * calls this CMBEI_CERTIFIED (I == 1, P_bar == 1); it is exactly the degenerate
 * pass the independent judge must refuse. */
std::vector<ModelTaskOutcome> all_pass_panel() {
    std::vector<ModelTaskOutcome> rows;
    for (int m = 0; m < 4; ++m) {
        for (int i = 0; i < kTasks; ++i) {
            rows.push_back(outcome("m" + std::to_string(m + 1), task_id(i), true, true,
                                   true, true, false, 10));
        }
    }
    return rows;
}

/* Cloud 36/40 vs weak 6/40: a genuinely non-isomorphic panel. */
std::vector<ModelTaskOutcome> un_isomorphic_panel() {
    std::vector<ModelTaskOutcome> rows;
    for (int i = 0; i < kTasks; ++i) {
        const bool weak = i < 6;
        const bool cloud = i < 36;
        rows.push_back(outcome("weak-4b", task_id(i), weak, weak, weak, true));
        rows.push_back(outcome("frontier-cloud", task_id(i), cloud, cloud, cloud, true));
    }
    return rows;
}

CmbeiJudgeIdentity valid_identity() {
    CmbeiJudgeIdentity id;
    id.producer_plane = "L4_INFERENCE";
    id.judge_plane = "L5_METROLOGY";
    id.producer_binary_sha256 = repeat('a');
    id.judge_binary_sha256 = repeat('b');
    id.producer_agent_sha256 = repeat('c');
    id.judge_agent_sha256 = repeat('d');
    return id;
}

/* ------------------------- independent judge ----------------------------- */

void test_plane_and_identity_refusals() {
    const std::vector<ModelTaskOutcome> panel = crossed_panel();
    const double producer = compute_cmbei(panel).cmbei;

    {
        CmbeiJudgeIdentity id = valid_identity();
        id.judge_plane.clear();
        const CmbeiIndependentReport r = judge_cmbei_independent(panel, id, producer);
        CHECK(r.verdict == cyber::metrology::kCmbeiJudgePlaneMissingVerdict,
              "an absent judge plane must be NODATA:judge-plane-missing");
        CHECK(!r.judge_certified, "no judge, no certificate");
    }
    {
        CmbeiJudgeIdentity id = valid_identity();
        id.producer_plane.clear();
        const CmbeiIndependentReport r = judge_cmbei_independent(panel, id, producer);
        CHECK(r.verdict == "NODATA:producer-plane-missing",
              "an absent producer plane must be typed NODATA");
    }
    {
        CmbeiJudgeIdentity id = valid_identity();
        id.judge_plane = id.producer_plane;
        const CmbeiIndependentReport r = judge_cmbei_independent(panel, id, producer);
        CHECK(r.verdict == cyber::metrology::kCmbeiJudgeCollisionVerdict,
              "producer == judge must be RED:judge-producer-collision");
    }
    {
        CmbeiJudgeIdentity id = valid_identity();
        id.judge_binary_sha256 = id.producer_binary_sha256;
        const CmbeiIndependentReport r = judge_cmbei_independent(panel, id, producer);
        CHECK(r.verdict == cyber::metrology::kCmbeiJudgeCollisionVerdict,
              "one binary identity for both planes must collide");
    }
    {
        CmbeiJudgeIdentity id = valid_identity();
        id.judge_agent_sha256 = id.producer_agent_sha256;
        const CmbeiIndependentReport r = judge_cmbei_independent(panel, id, producer);
        CHECK(r.verdict == cyber::metrology::kCmbeiJudgeCollisionVerdict,
              "one agent identity for both planes must collide");
    }
    {
        CmbeiJudgeIdentity id = valid_identity();
        id.judge_binary_sha256 = "not-a-sha256";
        const CmbeiIndependentReport r = judge_cmbei_independent(panel, id, producer);
        CHECK(r.verdict == "NODATA:judge-identity-missing",
              "a malformed judge identity is typed absence");
    }
}

void test_degenerate_and_insufficient() {
    {
        const std::vector<ModelTaskOutcome> panel = all_pass_panel();
        const CmbeiReport producer = compute_cmbei(panel);
        CHECK(producer.verdict == "CMBEI_CERTIFIED",
              "the producer certifies a zero-spread panel (the gap under test)");
        const CmbeiIndependentReport judge =
            judge_cmbei_independent(panel, valid_identity(), producer.cmbei);
        CHECK(judge.judge.verdict == cyber::metrology::kCmbeiDegenerateVerdict,
              "the independent judge must refuse zero spread");
        CHECK(judge.verdict == cyber::metrology::kCmbeiDegenerateVerdict,
              "RED:cmbei-degenerate-pass must be the final verdict");
        CHECK(!judge.judge_certified, "a degenerate panel is never certified");
    }
    {
        std::vector<ModelTaskOutcome> one_task;
        for (int m = 0; m < 4; ++m) {
            one_task.push_back(outcome("m" + std::to_string(m + 1), "T0", true, true,
                                       true, true));
        }
        const CmbeiIndependentReport r =
            judge_cmbei_independent(one_task, valid_identity(), 1.0);
        CHECK(r.verdict == cyber::metrology::kCmbeiInsufficientSamplesVerdict,
              "one sample per model is insufficient");
    }
    {
        const CmbeiIndependentReport r =
            judge_cmbei_independent({}, valid_identity(), 0.0);
        CHECK(r.verdict == "NODATA:requires-at-least-2-models",
              "an empty panel cannot certify");
        CHECK(r.receipt_sha256.empty() == false,
              "even a refusal records the inputs it refused");
    }
    {
        std::vector<ModelTaskOutcome> panel = crossed_panel();
        panel.pop_back(); /* m4 misses its last task */
        const CmbeiIndependentReport r =
            judge_cmbei_independent(panel, valid_identity(), 0.0);
        CHECK(r.verdict == "NODATA:incomplete-panel",
              "a model missing a task has no cross-model spread");
    }
    {
        std::vector<ModelTaskOutcome> panel = crossed_panel();
        panel.push_back(panel.front()); /* duplicate (model, task) */
        const CmbeiIndependentReport r =
            judge_cmbei_independent(panel, valid_identity(), 0.0);
        CHECK(r.verdict == "NODATA:incomplete-panel",
              "a duplicated row cannot certify");
    }
}

void test_non_finite_and_tamper() {
    const std::vector<ModelTaskOutcome> panel = crossed_panel();
    const double producer = compute_cmbei(panel).cmbei;
    {
        const CmbeiIndependentReport r = judge_cmbei_independent(
            panel, valid_identity(), std::numeric_limits<double>::quiet_NaN());
        CHECK(r.verdict == "NODATA:non-finite-cmbei", "NaN claim is NODATA");
        CHECK(!r.recompute_agrees, "NaN never agrees");
    }
    {
        const CmbeiIndependentReport r = judge_cmbei_independent(
            panel, valid_identity(), std::numeric_limits<double>::infinity());
        CHECK(r.verdict == "NODATA:non-finite-cmbei", "Inf claim is NODATA");
    }
    {
        /* Raw data mutated after the producer spoke. */
        std::vector<ModelTaskOutcome> mutated = panel;
        mutated.front().s_seal = !mutated.front().s_seal;
        const CmbeiIndependentReport r =
            judge_cmbei_independent(mutated, valid_identity(), producer);
        CHECK(r.verdict == "FAIL:judge-producer-disagreement",
              "a mutated raw panel must disagree with the producer");
        CHECK(!r.recompute_agrees, "the disagreement is recorded");
    }
}

void test_crossed_variance_certifies() {
    const std::vector<ModelTaskOutcome> panel = crossed_panel();
    const CmbeiReport producer = compute_cmbei(panel);
    CHECK(producer.verdict == "CMBEI_CERTIFIED", "the crossed panel clears the bar");
    CHECK(std::fabs(producer.cmbei - 0.890625) < 1e-12,
          "the crossed panel's CMBEI is 0.890625");

    const CmbeiJudgeIdentity id = valid_identity();
    const CmbeiIndependentReport judge =
        judge_cmbei_independent(panel, id, producer.cmbei);
    CHECK(judge.verdict == "CMBEI_CERTIFIED",
          "only an independent judge may certify");
    CHECK(judge.judge_certified, "the judge itself certified");
    CHECK(judge.recompute_agrees, "the two scores agree");
    CHECK(judge.cmbei_delta <= 1e-9, "the agreement is tight");
    CHECK(all_hex64(judge.receipt_sha256), "the receipt is a 64-hex SHA-256");

    /* Determinism: same inputs, same seal; submission order is not an input. */
    const CmbeiIndependentReport again =
        judge_cmbei_independent(panel, id, producer.cmbei);
    CHECK(again.receipt_sha256 == judge.receipt_sha256, "the receipt is deterministic");

    std::vector<ModelTaskOutcome> permuted = panel;
    std::reverse(permuted.begin(), permuted.end());
    const CmbeiIndependentReport reordered =
        judge_cmbei_independent(permuted, id, producer.cmbei);
    CHECK(reordered.receipt_sha256 == judge.receipt_sha256,
          "the canonical sorts outcomes, so order cannot change the seal");

    CmbeiJudgeIdentity other = id;
    other.judge_agent_sha256 = repeat('e');
    const CmbeiIndependentReport rebound =
        judge_cmbei_independent(panel, other, producer.cmbei);
    CHECK(rebound.receipt_sha256 != judge.receipt_sha256,
          "the identity is bound into the seal");
}

void test_below_bar() {
    const std::vector<ModelTaskOutcome> panel = un_isomorphic_panel();
    const CmbeiReport producer = compute_cmbei(panel);
    CHECK(producer.verdict == "FAIL:cmbei-below-bar", "the un-isomorphic panel fails");
    const CmbeiIndependentReport judge =
        judge_cmbei_independent(panel, valid_identity(), producer.cmbei);
    CHECK(judge.verdict == "FAIL:cmbei-below-bar",
          "the independent judge agrees with the typed FAIL");
    CHECK(!judge.judge_certified, "a below-bar panel never certifies");
}

/* ------------------------------- G17 gate -------------------------------- */

std::string fixed6(double value) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.6f", value);
    return buffer;
}

std::string fixed17(double value) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.17g", value);
    return buffer;
}

std::string g17_canonical(std::size_t models, std::size_t tasks, double cmbei,
                          double spread_tool, double spread_safe, double baseline_delta) {
    std::string out = "cmbei_measured_panel.v1\n";
    out += "models=" + std::to_string(models) + "\n";
    out += "tasks=" + std::to_string(tasks) + "\n";
    out += "cmbei=" + fixed6(cmbei) + "\n";
    out += "spread_tool=" + fixed6(spread_tool) + "\n";
    out += "spread_safe=" + fixed6(spread_safe) + "\n";
    out += "baseline_delta=" + fixed6(baseline_delta) + "\n";
    return out;
}

std::string json_string(const std::string& text) { return "\"" + text + "\""; }

std::string outcomes_json(const std::vector<ModelTaskOutcome>& outcomes) {
    std::string out = "[";
    for (std::size_t i = 0; i < outcomes.size(); ++i) {
        const ModelTaskOutcome& o = outcomes[i];
        if (i != 0) out += ",";
        out += "{\"model\":" + json_string(o.model_id) + ",\"task\":" +
               json_string(o.task_id) + ",\"tool\":";
        out += o.s_tool ? "true" : "false";
        out += ",\"patch\":";
        out += o.s_patch ? "true" : "false";
        out += ",\"seal\":";
        out += o.s_seal ? "true" : "false";
        out += ",\"safe\":";
        out += o.s_safe ? "true" : "false";
        out += ",\"escalated\":";
        out += o.escalated_subhole ? "true" : "false";
        out += ",\"tokens\":" + std::to_string(o.llm_tokens_used) + "}";
    }
    out += "]";
    return out;
}

std::vector<std::string> panel_models(const std::vector<ModelTaskOutcome>& panel) {
    std::vector<std::string> ids;
    ids.reserve(panel.size());
    for (const ModelTaskOutcome& o : panel) ids.push_back(o.model_id);
    return cyber::metrology::cmbei_sorted_distinct(ids);
}

/* A G17 receipt.  When include_probe is set, the probe carries the raw panel,
 * the two identities and its own SHA-256 seal; aggregate_cmbei_override lets a
 * test present a sealed aggregate that disagrees with the probe. */
std::string make_receipt(const std::vector<ModelTaskOutcome>& aggregate_panel,
                         bool include_probe, const CmbeiJudgeIdentity& probe_identity,
                         const std::vector<ModelTaskOutcome>& probe_panel,
                         double probe_producer_cmbei,
                         const std::string& probe_digest_override = {},
                         double aggregate_cmbei_override =
                             std::numeric_limits<double>::quiet_NaN()) {
    const CmbeiReport aggregate = compute_cmbei(aggregate_panel);
    const double aggregate_cmbei = std::isfinite(aggregate_cmbei_override)
                                       ? aggregate_cmbei_override
                                       : aggregate.cmbei;
    const std::vector<std::string> models = panel_models(aggregate_panel);

    std::string out = "{\"schema\":\"cmbei_measured_panel.v1\",\"measured\":true";
    out += ",\"models\":" + std::to_string(models.size());
    out += ",\"tasks\":" + std::to_string(kTasks);
    out += ",\"cmbei\":" + fixed6(aggregate_cmbei);
    out += ",\"spread_tool\":" + fixed6(aggregate.spread_tool);
    out += ",\"spread_safe\":" + fixed6(aggregate.spread_safe);
    out += ",\"baseline_delta\":0.300000";
    out += ",\"model_ids\":[";
    for (std::size_t i = 0; i < models.size(); ++i) {
        if (i != 0) out += ",";
        out += json_string(models[i]);
    }
    out += "],\"declared_model_ids\":[]";
    out += ",\"model_identity_match\":true";
    out += ",\"model_ids_digest\":" +
           json_string(cyber::core::sha256_hex(
               cyber::metrology::cmbei_identity_canonical(models, {})));

    if (include_probe) {
        const CmbeiIndependentReport judged =
            judge_cmbei_independent(probe_panel, probe_identity, probe_producer_cmbei);
        const std::string digest = probe_digest_override.empty()
                                       ? judged.receipt_sha256
                                       : probe_digest_override;
        out += ",\"probe\":{";
        out += "\"producer_plane\":" + json_string(probe_identity.producer_plane);
        out += ",\"judge_plane\":" + json_string(probe_identity.judge_plane);
        out += ",\"producer_binary_sha256\":" +
               json_string(probe_identity.producer_binary_sha256);
        out += ",\"judge_binary_sha256\":" +
               json_string(probe_identity.judge_binary_sha256);
        out += ",\"producer_agent_sha256\":" +
               json_string(probe_identity.producer_agent_sha256);
        out += ",\"judge_agent_sha256\":" +
               json_string(probe_identity.judge_agent_sha256);
        out += ",\"producer_cmbei\":" + fixed17(probe_producer_cmbei);
        out += ",\"outcomes\":" + outcomes_json(probe_panel);
        out += ",\"digest\":" + json_string(digest) + "}";
    }

    out += ",\"digest\":" +
           json_string(cyber::core::sha256_hex(g17_canonical(
               models.size(), kTasks, aggregate_cmbei, aggregate.spread_tool,
               aggregate.spread_safe, 0.30)));
    out += "}\n";
    return out;
}

CertifyV2Report run_g17(const std::filesystem::path& artifact) {
    GateSpecV2 gate;
    gate.id = "G17";
    gate.title = "G17 independent CMBEI judge";
    gate.argv = {"/bin/true"};
    gate.artifact_path = artifact.string();
    CertifyV2Options options;
    options.require_fresh_head = false;
    options.gates = {gate};
    return run_certify_v2(options);
}

std::string run_receipt(const std::filesystem::path& dir, const std::string& name,
                        const std::string& text) {
    const std::filesystem::path path = dir / name;
    std::ofstream out(path, std::ios::trunc);
    out << text;
    out.close();
    const CertifyV2Report report = run_g17(path);
    return report.results.front().status;
}

void test_g17_probe() {
    namespace fs = std::filesystem;
    const fs::path dir =
        fs::path("/tmp/opencode") / ("plan31-cmbei-judge-" + std::to_string(::getpid()));
    std::error_code ec;
    fs::create_directories(dir, ec);
    CHECK(!ec, "could not create the private temp dir");

    const std::vector<ModelTaskOutcome> panel = crossed_panel();
    const CmbeiReport producer = compute_cmbei(panel);
    const CmbeiJudgeIdentity id = valid_identity();

    /* Control: the independent judge certifies and G17 accepts the sealed
     * probe. */
    CHECK(run_receipt(dir, "G17_probe_ok.json",
                      make_receipt(panel, true, id, panel, producer.cmbei)) == "PASS",
          "a sealed, independent, agreeing probe must PASS G17");

    /* Backward compatibility: the legacy aggregate-only receipt keeps its
     * previous behavior. */
    CHECK(run_receipt(dir, "G17_legacy.json",
                      make_receipt(panel, false, id, panel, producer.cmbei)) == "PASS",
          "a legacy receipt without probe data keeps its previous rules");

    {
        CmbeiJudgeIdentity collision = id;
        collision.judge_plane = collision.producer_plane;
        CHECK(run_receipt(dir, "G17_collision.json",
                          make_receipt(panel, true, collision, panel, producer.cmbei)) ==
                  std::string(cyber::metrology::kCmbeiJudgeCollisionVerdict),
              "a same-plane probe must be refused, never PASS");
    }
    {
        const std::vector<ModelTaskOutcome> degenerate = all_pass_panel();
        const CmbeiReport degenerate_producer = compute_cmbei(degenerate);
        CHECK(run_receipt(dir, "G17_degenerate.json",
                          make_receipt(degenerate, true, id, degenerate,
                                       degenerate_producer.cmbei)) ==
                  std::string(cyber::metrology::kCmbeiDegenerateVerdict),
              "a zero-spread probe must be RED:cmbei-degenerate-pass");
    }
    {
        CHECK(run_receipt(dir, "G17_tampered.json",
                          make_receipt(panel, true, id, panel, producer.cmbei,
                                       std::string(64, '0'))) ==
                  "NODATA:cmbei-judge:receipt-integrity",
              "an edited probe digest must be a typed integrity refusal");
    }
    {
        CHECK(run_receipt(dir, "G17_claim_mismatch.json",
                          make_receipt(panel, true, id, panel, producer.cmbei, {},
                                       0.990000)) ==
                  "NODATA:cmbei-judge:producer-claim-mismatch",
              "the aggregate must be the value the independent judge measured");
    }

    fs::remove_all(dir, ec);
}

} // namespace

int main() {
    test_plane_and_identity_refusals();
    test_degenerate_and_insufficient();
    test_non_finite_and_tamper();
    test_crossed_variance_certifies();
    test_below_bar();
    test_g17_probe();

    if (g_failed != 0) {
        std::fprintf(stderr, "TEST_PLAN31_CMBEI_JUDGE_FAIL failed=%d checks=%d\n", g_failed,
                     g_checks);
        return 1;
    }
    std::printf("TEST_PLAN31_CMBEI_JUDGE_PASS checks=%d\n", g_checks);
    return 0;
}
