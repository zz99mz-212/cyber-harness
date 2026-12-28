#include "cyber/experiment_receipt.hpp"
#include "cyber/experiment_validation.hpp"
#include "cyber/frontier_planner.hpp"

#include "scratch_root.hpp"

#include <cmath>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

using namespace cyber::experiment;
using namespace cyber::validation;

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "        \
                      << (msg) << "\n";                                           \
            return false;                                                         \
        }                                                                         \
    } while (0)

void run_test(const char* name, bool (*fn)()) {
    if (fn()) {
        std::cout << "[PASS] " << name << "\n";
        ++g_passed;
    } else {
        std::cout << "[FAIL] " << name << "\n";
        ++g_failed;
    }
}

std::string hex64(char c) { return std::string(64, c); }

ExperimentReceipt full_receipt() {
    ExperimentReceipt r;
    r.experiment_id = "E-V8";
    r.hypothesis = "post-seal design mutation is rejected by digest check";
    r.metric = "validation_ok";
    r.direction = "maximize";
    r.decision_rule = "reject_on_prereg_sha_mismatch";
    r.baseline_id = "intact_sealed_receipt";
    r.seeds = {101ULL, 202ULL, 303ULL};
    r.kill_line = "tampered_receipt_accepted";
    r.retire_condition = RetireCondition::defaults().describe();
    r.verdict = ExperimentVerdict::Held;
    r.verdict_reason = "intact";
    r.evidence_refs = {"receipt://eval_v2/E-V8"};
    ExperimentAblation a;
    a.id = "ablation-a";
    a.effect = -0.1;
    a.verdict = "KEPT";
    r.ablations.push_back(a);
    r.producer_plane = "L5_validation_probe";
    r.judge_plane = "L5_validation_verifier";
    r.code_sha256 = cyber::core::sha256_hex("code-v1");
    r.config_sha256 = cyber::core::sha256_hex("config-v1");
    r.model_sha256 = cyber::core::sha256_hex("model-v1");
    r.harness_sha256 = cyber::core::sha256_hex("harness-v1");
    r.training_cutoff = "2026-01-01";
    r.contamination_probe = "13gram-audit:PASS";
    r.proof_level = "N0_SCHEMA_ONLY";
    r.surface_a_accepted = true;
    r.surface_b_bound = true;
    r.surface_c_hidden_tests_passed = false;
    r.correction_tag = "MODEL";
    r.artifact_path = "artifact://E-V8/receipt.json";
    r.fresh_process_verified = true;
    seal_experiment_receipt(r);
    return r;
}

std::string read_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

void write_text(const std::string& path, const std::string& body) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(body.data(), static_cast<std::streamsize>(body.size()));
}

bool test_eight_property_experiment_receipt() {
    const ExperimentReceipt base = full_receipt();
    CHECK(validate_experiment_receipt(base).ok, "full 8-property receipt validates");
    CHECK(!validate_experiment_receipt(base).fresh_process_verified,
          "pure struct validation never claims fresh-process verification");

    auto expect_reason = [&](ExperimentReceipt r, const std::string& reason,
                             const char* label) -> bool {
        seal_experiment_receipt(r);
        const auto v = validate_experiment_receipt(r);
        if (v.ok || v.reason != reason) {
            std::cerr << "  [" << label << "] expected=" << reason
                      << " got=" << (v.ok ? "OK" : v.reason) << "\n";
            return false;
        }
        return true;
    };

    /* Property 1: prereg SHA + drift. */
    {
        ExperimentReceipt r = base;
        r.decision_rule = "changed_after_seal";
        const auto v = validate_experiment_receipt(r);
        CHECK(!v.ok && v.reason == "RED:preregistration-digest-mismatch",
              "property 1 post-hoc design drift refused");
        ExperimentReceipt missing = base;
        missing.preregistration_sha256.clear();
        const auto v2 = validate_experiment_receipt(missing);
        CHECK(!v2.ok && v2.reason == "NODATA:preregistration-digest-absent",
              "property 1 missing prereg digest typed");
    }
    /* Property 2: producer != judge. */
    {
        ExperimentReceipt r = base;
        r.judge_plane = r.producer_plane;
        CHECK(expect_reason(r, "RED:producer-is-judge", "producer==judge"),
              "property 2 producer==judge refused");
        ExperimentReceipt m = base;
        m.producer_plane = "NODATA:missing-producer-plane";
        CHECK(expect_reason(m, "NODATA:missing-producer-plane", "producer missing"),
              "property 2 missing producer typed");
    }
    /* Property 3: matched baseline. */
    {
        ExperimentReceipt r = base;
        r.baseline_id.clear();
        const auto v = validate_experiment_receipt(r);
        CHECK(!v.ok && v.reason == "NODATA:matched-control-absent",
              "property 3 missing control refused");
    }
    /* Property 4: >= 2 seeds. */
    {
        ExperimentReceipt one = base;
        one.seeds = {101ULL};
        CHECK(expect_reason(one, "RED:single-seed-insufficient", "single seed"),
              "property 4 single seed refused");
        ExperimentReceipt zero = base;
        zero.seeds.clear();
        CHECK(expect_reason(zero, "NODATA:missing-seeds", "zero seeds"),
              "property 4 zero seeds typed missing");
    }
    /* Property 5: provenance / REFORMS / contamination + proof_level. */
    {
        ExperimentReceipt r = base;
        r.code_sha256 = "NODATA:missing-code-sha256";
        CHECK(expect_reason(r, "NODATA:missing-code-sha256", "code sha"),
              "property 5 code sha missing");
        r = base;
        r.training_cutoff.clear();
        CHECK(expect_reason(r, "NODATA:missing-training-cutoff", "training cutoff"),
              "property 5 training cutoff missing");
        r = base;
        r.contamination_probe.clear();
        CHECK(expect_reason(r, "NODATA:missing-contamination-probe", "contamination"),
              "property 5 contamination probe missing");
        r = base;
        r.proof_level = "NODATA:missing-proof-level";
        CHECK(expect_reason(r, "NODATA:missing-proof-level", "proof level missing"),
              "property 5 missing proof level");
        r = base;
        r.proof_level = "N9_UNKNOWN";
        CHECK(expect_reason(r, "RED:proof-level-unknown:N9_UNKNOWN", "proof level invalid"),
              "property 5 invalid proof level refused");
    }
    /* Property 6: surface A/B/C separate. */
    {
        ExperimentReceipt r = base;
        r.surface_a_accepted = std::nullopt;
        CHECK(expect_reason(r, "NODATA:missing-surface-a-accepted", "surface a"),
              "property 6 surface A missing");
        r = base;
        r.surface_b_bound = std::nullopt;
        CHECK(expect_reason(r, "NODATA:missing-surface-b-bound", "surface b"),
              "property 6 surface B missing");
        r = base;
        r.surface_c_hidden_tests_passed = std::nullopt;
        CHECK(expect_reason(r, "NODATA:missing-surface-c-hidden-tests-passed",
                            "surface c"),
              "property 6 surface C missing");
    }
    /* Property 7: correction tag semantics. */
    {
        ExperimentReceipt r = base;
        r.correction_tag.clear();
        CHECK(expect_reason(r, "NODATA:missing-correction-tag", "correction missing"),
              "property 7 correction tag missing");
        r = base;
        r.correction_tag = "BOGUS";
        CHECK(expect_reason(r, "RED:correction-tag-invalid", "correction invalid"),
              "property 7 invalid correction tag refused");
        r = base;
        r.correction_tag = "MODEL";
        r.proof_level = "RERUN_SAME_BINARY";
        CHECK(expect_reason(r, "NODATA:model-self-review-not-proof", "model promoted"),
              "property 7 MODEL tag never proof");
        r = base;
        r.correction_tag = "EXTERNALLY_CORRECTED";
        r.proof_level = "RERUN_SAME_BINARY";
        seal_experiment_receipt(r);
        CHECK(validate_experiment_receipt(r).ok,
              "property 7 EXTERNALLY_CORRECTED may carry promoted proof level");
    }
    /* Property 8: persisted artifact + fresh-process verification. */
    {
        ExperimentReceipt r = base;
        r.artifact_path = "NODATA:missing-artifact-path";
        CHECK(expect_reason(r, "NODATA:missing-artifact-path", "artifact missing"),
              "property 8 artifact missing");
        r = base;
        r.fresh_process_verified = false;
        CHECK(expect_reason(r, "NODATA:missing-fresh-process-verify", "fresh flag"),
              "property 8 fresh flag false refused");

        test_support::ScratchRoot scratch;
        const std::string path = (scratch / "receipt.json").string();
        const std::string json = serialize_experiment_receipt_json(base);
        write_text(path, json);
        ExperimentReceipt parsed;
        const auto file_chk = verify_experiment_receipt_file(path, &parsed);
        CHECK(file_chk.ok && file_chk.fresh_process_verified,
              "property 8 persisted file verifies fresh");
        CHECK(parsed.payload_sha256 == base.payload_sha256,
              "property 8 parsed hashes match");
        CHECK(file_chk.artifact_sha256 == cyber::core::sha256_hex(json),
              "property 8 artifact sha bound to persisted bytes");

        /* No pure struct-only bypass: tampered persisted bytes are refused. */
        ExperimentReceipt tampered = base;
        tampered.payload_sha256[0] = (tampered.payload_sha256[0] == 'a') ? 'b' : 'a';
        const std::string bad_json = serialize_experiment_receipt_json(tampered);
        const auto bad_j = verify_experiment_receipt_json(bad_json);
        CHECK(!bad_j.ok && bad_j.reason == "RED:payload-sha-mismatch",
              "property 8 tampered persisted hash refused");
        write_text(path, bad_json);
        const auto bad_f = verify_experiment_receipt_file(path);
        CHECK(!bad_f.ok && bad_f.reason == "RED:payload-sha-mismatch",
              "property 8 tampered persisted file refused");
    }
    /* Legacy v1 receipt: typed NODATA:missing-* migration, never a pass. */
    {
        const std::string legacy_json =
            "{\"schema\":\"cyber.experiment_receipt.v1\","
            "\"experiment_id\":\"E-V8\","
            "\"hypothesis\":\"legacy\","
            "\"metric\":\"m\","
            "\"direction\":\"maximize\","
            "\"decision_rule\":\"rule\","
            "\"baseline_id\":\"ctrl\","
            "\"seeds\":[101,202],"
            "\"kill_line\":\"k\","
            "\"retire_condition\":\"r\","
            "\"verdict\":\"HELD\","
            "\"verdict_reason\":\"v\","
            "\"evidence_refs\":[\"ev\"],"
            "\"ablations\":[]}";
        ExperimentReceipt parsed;
        const auto p = parse_experiment_receipt_json(legacy_json, &parsed);
        CHECK(p.ok, "legacy JSON parses");
        CHECK(parsed.producer_plane == "NODATA:missing-producer-plane" &&
                  parsed.judge_plane == "NODATA:missing-judge-plane" &&
                  parsed.correction_tag == "NODATA:missing-correction-tag",
              "legacy JSON fills typed NODATA:missing-* tokens");
        const auto v = verify_experiment_receipt_json(legacy_json);
        CHECK(!v.ok && v.reason.rfind("NODATA:missing-", 0) == 0,
              "legacy receipt refused with typed NODATA:missing-*");
        std::string migrated;
        const auto m = migrate_legacy_experiment_receipt_json(legacy_json, &migrated);
        CHECK(m.ok && migrated.find("NODATA:missing-") != std::string::npos,
              "migration serializes typed absent blocks");
        const auto mv = verify_experiment_receipt_json(migrated);
        CHECK(!mv.ok && mv.reason.rfind("NODATA:missing-", 0) == 0,
              "migrated legacy receipt still never a pass");

        ExperimentReceipt legacy_struct = full_receipt();
        legacy_struct.schema = kExperimentReceiptLegacySchema;
        legacy_struct.producer_plane.clear();
        legacy_struct.judge_plane.clear();
        legacy_struct.artifact_path.clear();
        legacy_struct.fresh_process_verified = false;
        legacy_struct.surface_a_accepted = std::nullopt;
        seal_experiment_receipt(legacy_struct);
        const std::string legacy_ser = serialize_experiment_receipt_json(legacy_struct);
        CHECK(legacy_ser.find("NODATA:missing-") != std::string::npos,
              "legacy struct serializes typed missing fields");
        CHECK(!verify_experiment_receipt_json(legacy_ser).ok,
              "legacy struct never fabricated pass");

        /* Pure pre-v2 receipt: structural compatibility stays ok, strict
         * eight-property validation and fresh verification refuse it. */
        ExperimentReceipt old_style;
        old_style.experiment_id = "legacy:exp-1";
        old_style.hypothesis = "legacy hypothesis";
        old_style.metric = "metric";
        old_style.direction = "maximize";
        old_style.decision_rule = "rule";
        old_style.baseline_id = "ctrl";
        old_style.seeds = {1ULL, 2ULL};
        old_style.kill_line = "kill";
        old_style.retire_condition = RetireCondition::defaults().describe();
        old_style.verdict = ExperimentVerdict::Held;
        old_style.verdict_reason = "held";
        old_style.evidence_refs = {"ev"};
        seal_experiment_receipt(old_style);
        CHECK(validate_experiment_receipt(old_style).ok,
              "legacy shape keeps structural backward compatibility");
        const auto strict_old = validate_experiment_receipt_strict(old_style);
        CHECK(!strict_old.ok && strict_old.reason.rfind("NODATA:missing-", 0) == 0,
              "strict eight-property validation refuses legacy shape");
        const std::string old_json = serialize_experiment_receipt_json(old_style);
        CHECK(old_json.find("NODATA:missing-producer-plane") != std::string::npos,
              "legacy serialization emits typed missing tokens");
        CHECK(!verify_experiment_receipt_json(old_json).ok,
              "fresh verification refuses legacy shape");
    }
    return true;
}

ReplicationEvidence full_evidence() {
    ReplicationEvidence ev;
    ev.parent_run_sha256 = hex64('a');
    ev.producer_id = "producer-session-a";
    ev.replicator_id = "replicator-session-b";
    ev.parent_host_id = "host-1";
    ev.host_id = "host-2";
    ev.parent_build_sha256 = hex64('c');
    ev.build_sha256 = hex64('c');
    ev.parent_judge_sha256 = hex64('d');
    ev.judge_sha256 = hex64('e');
    ev.fresh_process_verify_pass = true;
    ev.agrees_in_ci = true;
    ev.external_tasks_post_cutoff = true;
    ev.external_task_count = 20;
    ev.mechanism_check_pass = true;
    ev.negative_results_logged = true;
    return ev;
}

bool test_five_level_proof_ladder() {
    const ReplicationEvidence full = full_evidence();
    const ReplicationReceipt n1 =
        evaluate_replication(full, ProofLevel::RerunSameBinary, 1234);
    const ReplicationReceipt n1b =
        evaluate_replication(full, ProofLevel::RerunSameBinary, 1234);
    CHECK(n1.awarded_level == ProofLevel::RerunSameBinary, "N1 awarded");
    CHECK(n1.replication_sha256 == n1b.replication_sha256,
          "replication receipt SHA deterministic");
    CHECK(n1.replication_sha256.size() == 64, "replication SHA is 256-bit");

    /* Ordering: each level exposes what it claims and caps at evidence. */
    struct Case { ProofLevel req; ProofLevel want; const char* token; };
    const std::vector<Case> cases = {
        {ProofLevel::RerunSameBinary, ProofLevel::RerunSameBinary, "PROMOTED:RERUN_SAME_BINARY"},
        {ProofLevel::RerunIndependentHost, ProofLevel::RerunIndependentHost, "PROMOTED:RERUN_INDEPENDENT_HOST"},
        {ProofLevel::Reimplemented, ProofLevel::Reimplemented, "PROMOTED:REIMPLEMENTED"},
        {ProofLevel::ExternalTasks, ProofLevel::ExternalTasks, "PROMOTED:EXTERNAL_TASKS"},
        {ProofLevel::MechanismAndPublicNegatives,
         ProofLevel::MechanismAndPublicNegatives,
         "PROMOTED:MECHANISM_AND_PUBLIC_NEGATIVES"},
    };
    for (const auto& c : cases) {
        const auto r = evaluate_replication(full, c.req, 1234);
        CHECK(r.awarded_level == c.want, "ladder awards requested supported level");
        CHECK(r.status == c.token, "ladder status token matches level");
        CHECK(proof_level_rank(r.awarded_level) <= proof_level_rank(r.requested_level),
              "award never exceeds request");
        ReplicationReceipt parsed;
        std::string why;
        CHECK(verify_replication_receipt_json(
                  serialize_replication_receipt_json(r), &parsed, &why),
              "sealed replication receipt verifies");
    }
    /* Premature request is capped with typed insufficiency, never promoted. */
    {
        const auto r = evaluate_replication(full, ProofLevel::MechanismAndPublicNegatives, 1234);
        ReplicationEvidence only_n1 = full;
        only_n1.parent_host_id = "same-host";
        only_n1.host_id = "same-host";
        const auto capped =
            evaluate_replication(only_n1, ProofLevel::MechanismAndPublicNegatives, 1234);
        CHECK(capped.awarded_level == ProofLevel::RerunSameBinary,
              "same-host evidence stops at N1");
        CHECK(capped.status.rfind("NODATA:proof-level-evidence-insufficient:awarded=RERUN_SAME_BINARY", 0) == 0,
              "insufficient evidence typed with awarded level");
        (void)r;
    }
    /* Claim exceeds request: raw ordering refusal. */
    {
        ReplicationReceipt forged = n1;
        forged.awarded_level = ProofLevel::ExternalTasks;
        forged.status = "PROMOTED:EXTERNAL_TASKS";
        seal_replication_receipt(forged);
        std::string why;
        CHECK(!verify_replication_receipt_json(
                  serialize_replication_receipt_json(forged), nullptr, &why),
              "award above requested refused");
        CHECK(why == "RED:replication-promotion-exceeds-request",
              "award above requested typed reason");
    }
    /* Claim exceeds evidence with requested N5 and only N1 evidence. */
    {
        ReplicationEvidence only_n1 = full;
        only_n1.parent_host_id = "same-host";
        only_n1.host_id = "same-host";
        ReplicationReceipt forged =
            evaluate_replication(only_n1, ProofLevel::MechanismAndPublicNegatives, 1234);
        forged.awarded_level = ProofLevel::MechanismAndPublicNegatives;
        forged.status = "PROMOTED:MECHANISM_AND_PUBLIC_NEGATIVES";
        seal_replication_receipt(forged);
        std::string why;
        CHECK(!verify_replication_receipt_json(
                  serialize_replication_receipt_json(forged), nullptr, &why),
              "forged N5 claim over N1 evidence refused");
        CHECK(why.rfind("RED:proof-level-claim-exceeds-evidence:", 0) == 0,
              "exceeds-evidence typed refusal");
    }
    /* Missing prerequisites downgrade with typed NODATA / RED. */
    {
        ReplicationEvidence ev = full;
        ev.fresh_process_verify_pass = false;
        const auto r = evaluate_replication(ev, ProofLevel::RerunSameBinary, 1234);
        CHECK(r.awarded_level == ProofLevel::SchemaOnly, "no fresh verify stays N0");
        CHECK(r.status == "NODATA:replication-not-collected", "N0 typed NODATA");
        ev = full;
        ev.replicator_id = ev.producer_id;
        const auto self = evaluate_replication(ev, ProofLevel::RerunSameBinary, 1234);
        CHECK(self.status == "RED:self-replication-forbidden",
              "self replication refused");
        ev = full;
        ev.negative_results_logged = false;
        const auto no_neg =
            evaluate_replication(ev, ProofLevel::MechanismAndPublicNegatives, 1234);
        CHECK(no_neg.awarded_level == ProofLevel::ExternalTasks,
              "missing public negatives stops at N4");
    }
    /* Writer round-trip + tamper rejection. */
    {
        test_support::ScratchRoot scratch;
        const std::string path = (scratch / "replication.json").string();
        std::string err;
        const auto n5 = evaluate_replication(full, ProofLevel::MechanismAndPublicNegatives, 1234);
        CHECK(write_replication_receipt_file(path, n5, &err), "replication writer writes");
        ReplicationReceipt parsed;
        std::string why;
        CHECK(verify_replication_receipt_json(read_text(path), &parsed, &why),
              "written replication receipt verifies");
        CHECK(parsed.awarded_level == ProofLevel::MechanismAndPublicNegatives &&
                  parsed.replication_sha256 == n5.replication_sha256,
              "written receipt round-trips SHA and level");
        std::string tampered = read_text(path);
        const auto pos = tampered.find("\"external_task_count\":20");
        CHECK(pos != std::string::npos, "replication JSON has external_task_count");
        tampered.replace(pos, std::string("\"external_task_count\":20").size(),
                         "\"external_task_count\":21");
        CHECK(!verify_replication_receipt_json(tampered, nullptr, &why) &&
                  why == "RED:replication-sha-mismatch",
              "externally tampered replication receipt refused");
    }
    return true;
}

bool test_canary_real_gates_and_regression_fault() {
    const auto all = run_canary_battery();
    CHECK(all.size() == 14, "14 canaries run");
    for (const auto& c : all) {
        CHECK(c.tripped_as_expected, "canary tripped expected token");
        CHECK(c.observed_token == c.expected_token,
              "observed token equals expected");
    }
    for (const auto& c : all) {
        const auto normal = probe_canary_gate(c.canary_id);
        CHECK(normal.tripped, "production gate catches canary injection");
        CHECK(normal.clean_control_passed,
              "clean control accepted through same production gate: " +
                  c.canary_id);
        CHECK(!normal.clean_control_token.empty() &&
                  normal.clean_control_token != c.expected_token,
              "clean control yields a distinct non-rejection token: " +
                  c.canary_id);
        CHECK(normal.observed_token == c.expected_token,
              "injected fault yields expected rejection token: " + c.canary_id);
    }
    {
        const auto unknown = probe_canary_gate("CW_38_99");
        CHECK(!unknown.tripped && !unknown.clean_control_passed &&
                  unknown.clean_control_token.empty(),
              "unknown canary fails closed without a clean-control pass");
    }

    /* Direct matched negative controls on the new production gates. */
    {
        ConditionMatchSpec s;
        s.treatment_seeds = {1ULL, 2ULL};
        s.control_seeds = {1ULL, 2ULL};
        s.treatment_model_sha256 = "m";
        s.control_model_sha256 = "m";
        s.treatment_harness_sha256 = "h";
        s.control_harness_sha256 = "h";
        s.treatment_budget_tokens = 64;
        s.control_budget_tokens = 64;
        CHECK(check_matched_conditions(s).matched, "matched conditions pass");
        s.control_seeds = {1ULL, 999ULL};
        CHECK(check_matched_conditions(s).token == "RED:unmatched-conditions",
              "unmatched seeds refused");
        s.control_seeds = s.treatment_seeds;
        s.control_model_sha256 = "other";
        s.control_harness_sha256 = "other";
        CHECK(check_matched_conditions(s).token == "NODATA:confounded-model-harness",
              "confounded model+harness typed NODATA");
    }
    {
        RunLedgerSpec s;
        s.expected_run_ids = {"r0", "r1", "r2"};
        s.recorded_run_ids = {"r0", "r2"};
        CHECK(check_run_ledger_completeness(s).token == "RED:deleted-failure",
              "deleted failure detected");
        s.recorded_run_ids = {"r0", "r1", "r2"};
        CHECK(check_run_ledger_completeness(s).complete, "complete ledger passes");
    }
    {
        DifferentialKnobPair p;
        p.on_present = true;
        p.off_present = true;
        p.on_metric = 0.8;
        p.off_metric = 0.4;
        const auto moved = validate_differential_knob(p);
        CHECK(moved.ok && moved.verdict == "MOVED_EXPECTED",
              "live differential knob moves");
        p.off_metric = 0.8;
        CHECK(validate_differential_knob(p).verdict == "RED:dead-knob",
              "zero-delta knob rejected");
        p.clamped = true;
        CHECK(validate_differential_knob(p).verdict == "RED:dead-knob",
              "clamped knob rejected");
    }
    return true;
}

bool test_prereg_fixtures() {
    namespace fs = std::filesystem;
    const fs::path dir("benchmarks/eval_v2/prereg");
    if (!fs::exists(dir)) {
        std::cout << "  [note] prereg fixture dir absent in cwd; skipped\n";
        return true;
    }
    int count = 0;
    for (const std::string& id : supported_experiments()) {
        const fs::path path = dir / (id + ".toml");
        CHECK(fs::exists(path), "prereg fixture present for " + id);
        const auto parsed = load_prereg_file(path.string());
        CHECK(parsed.ok, "prereg fixture parses: " + id + " reason=" + parsed.reason);
        CHECK(parsed.spec.experiment_id == id, "fixture experiment id matches");
        CHECK(parsed.spec.seeds.size() >= 2, "fixture declares >= 2 seeds");
        CHECK(parsed.spec.n_tasks > 0, "fixture declares n_tasks");
        CHECK(parsed.spec.fixture_sha256 == "NODATA:fixture-absent",
              "fixture records corpus absence, never fabricated hash");
        ++count;
    }
    CHECK(count == 16, "all 16 Plan 38 prereg fixtures present");
    const auto p = load_prereg_file((dir / "E-V1.toml").string());
    CHECK(p.ok, "E-V1 fixture parses");
    const auto run = run_validation_experiment("E-V1", p.spec, "artifact://fixture-test");
    CHECK(run.ok && validate_validation_receipt(run.receipt).ok,
          "fixture drives sealed validation receipt");
    return true;
}

bool test_ev_design_registry() {
    /* Every E-V1..E-V16 design is present, sealed and valid against the
     * Plan 38 section 2 minimums. */
    for (const std::string& id : supported_experiments()) {
        EvDesign d = default_ev_design(id);
        const EvDesignCheck chk = validate_ev_design(d);
        CHECK(chk.ok, "default EV design validates: " + id + " reason=" + chk.reason);
        CHECK(chk.fixture_state == "NODATA:fixture-absent",
              "design keeps corpus fixture absence typed");
        CHECK(d.min_n > 0 && d.n_tasks >= d.min_n, "design meets minimum n: " + id);
        CHECK(d.seeds.size() >= d.min_seeds, "design declares minimum seeds: " + id);
        CHECK(d.rule_kind != EvRuleKind::Absent, "design has a decision rule kind: " + id);
        CHECK(!d.kill_line.empty(), "design has a kill line: " + id);
        EvDesign sealed = d;
        seal_ev_design(sealed);
        CHECK(sealed.design_sha256.size() == 64, "design sealed with SHA-256");
        EvDesign parsed;
        std::string why;
        CHECK(verify_ev_design_json(serialize_ev_design_json(sealed), &parsed, &why),
              "sealed design JSON verifies: " + why);
        CHECK(parsed.design_sha256 == sealed.design_sha256, "design round-trips SHA");
        std::string tampered = serialize_ev_design_json(sealed);
        const auto pos = tampered.find("\"n_tasks\":");
        CHECK(pos != std::string::npos, "design JSON has n_tasks");
        const auto end = tampered.find_first_of("0123456789", pos);
        tampered[end] = tampered[end] == '9' ? '8' : '9';
        CHECK(!verify_ev_design_json(tampered, nullptr, &why) &&
                  why == "RED:ev-design-sha-mismatch",
              "post-seal design mutation is refused");
    }

    /* Fail-closed design checks. */
    {
        const EvDesign unknown = default_ev_design("E-V99");
        CHECK(validate_ev_design(unknown).reason == "NODATA:ev-design-absent:E-V99",
              "unknown design is typed NODATA");
        EvDesign d = default_ev_design("E-V1");
        d.n_tasks = d.min_n - 1;
        CHECK(validate_ev_design(d).reason.rfind("RED:ev-design-undersized", 0) == 0,
              "undersized design is RED");
        d = default_ev_design("E-V1");
        d.power = 0.5;
        CHECK(validate_ev_design(d).reason == "RED:ev-design-underpowered:E-V1",
              "underpowered design is RED");
        d = default_ev_design("E-V1");
        d.kill_line.clear();
        CHECK(validate_ev_design(d).reason == "RED:ev-design-kill-line-absent:E-V1",
              "missing kill line is RED");
        d = default_ev_design("E-V1");
        d.decision_rule.clear();
        CHECK(validate_ev_design(d).reason == "RED:ev-design-decision-rule-absent:E-V1",
              "missing decision rule is RED");
        d = default_ev_design("E-V1");
        d.seeds = {101ULL};
        CHECK(validate_ev_design(d).reason == "NODATA:insufficient-seeds",
              "single-seed design is NODATA");
        d = default_ev_design("E-V1");
        d.fixture_state = "not-a-sha";
        CHECK(validate_ev_design(d).reason == "RED:invalid-fixture-sha256",
              "malformed fixture digest is RED");
    }

    /* Registry audit: with the persisted prereg fixtures every design is
     * valid and every corpus fixture is still honestly absent. */
    {
        const EvDesignRegistryAudit audit =
            audit_ev_design_registry("benchmarks/eval_v2/prereg");
        CHECK(audit.designs_expected == 16, "audit expects 16 designs");
        CHECK(audit.designs_present == 16, "all 16 designs present");
        CHECK(audit.designs_valid == 16, "all 16 designs valid");
        CHECK(audit.fixtures_absent == 16, "all 16 corpus fixtures typed absent");
        CHECK(audit.red == 0, "no RED design entries");
        CHECK(audit.audit_sha256.size() == 64, "audit sealed with SHA-256");
        for (const auto& e : audit.entries) {
            CHECK(e.prereg_source.rfind("benchmarks/eval_v2/prereg/", 0) == 0 &&
                      e.prereg_source.find("@sha256:") != std::string::npos,
                  "audit binds each persisted prereg file: " + e.experiment_id);
            CHECK(e.fixture_state == "NODATA:fixture-absent",
                  "audit keeps corpus absence typed: " + e.experiment_id);
        }
        const std::string json = serialize_ev_design_audit_json(audit);
        CHECK(json.find(audit.audit_sha256) != std::string::npos,
              "audit JSON carries the seal");
    }
    {
        const EvDesignRegistryAudit audit = audit_ev_design_registry();
        CHECK(audit.designs_valid == 16, "canonical designs valid without files");
        CHECK(audit.entries.front().prereg_source == "NODATA:prereg-fixture-absent",
              "absent prereg fixture is typed, never invented");
    }
    /* The audit is load-bearing: a persisted fixture with an undersized
     * sample turns exactly that design RED (mutation of the real input). */
    {
        namespace fs = std::filesystem;
        test_support::ScratchRoot scratch;
        const fs::path dir = scratch.path();
        fs::create_directories(dir);
        const std::string source = "benchmarks/eval_v2/prereg/E-V1.toml";
        std::ifstream in(source, std::ios::binary);
        CHECK(static_cast<bool>(in), "E-V1 fixture readable for mutation");
        std::string body((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
        const auto pos = body.find("n_tasks = 60");
        CHECK(pos != std::string::npos, "fixture declares n_tasks");
        body.replace(pos, std::string("n_tasks = 60").size(), "n_tasks = 1");
        std::ofstream out(dir / "E-V1.toml", std::ios::binary | std::ios::trunc);
        out << body;
        out.close();
        const EvDesignRegistryAudit mutated = audit_ev_design_registry(dir.string());
        CHECK(mutated.designs_valid == 15, "mutated design is not counted valid");
        CHECK(mutated.red == 1, "mutated design is counted RED");
        CHECK(!mutated.entries.empty() &&
                  mutated.entries.front().status.rfind("RED:ev-design-undersized", 0) == 0,
              "E-V1 undersized mutation is RED:ev-design-undersized");
    }

    /* Deterministic power/sample-size calculation under the labelled MODEL
     * fixture: all 14 mean-effect designs meet power; the 2 mde==0 gate-count
     * designs are typed not-applicable; a too-large synthetic sigma fixture is
     * a real negative control that flags underpowered designs RED. */
    {
        const EvDesignRegistryAudit audit =
            audit_ev_design_registry("benchmarks/eval_v2/prereg");
        CHECK(audit.power_checked == 16, "16 persisted prereg designs power-checked");
        CHECK(audit.power_met_count == 16,
              "16/16 persisted prereg designs meet power at fixture");
        CHECK(audit.power_not_applicable == 0,
              "persisted fixtures declare nonzero mde for every design");
        CHECK(audit.power_red == 0, "no power red under declared fixture");
        const EvDesignRegistryAudit canonical = audit_ev_design_registry();
        CHECK(canonical.power_checked == 14,
              "14 canonical mean-effect designs power-checked");
        CHECK(canonical.power_met_count == 14,
              "14/14 canonical mean-effect designs meet power at fixture");
        CHECK(canonical.power_not_applicable == 2,
              "2 canonical zero-mde gate-count designs typed not-applicable");
        CHECK(audit.ev13_sequential_validation.find("SEQUENTIAL_EV_VALID") !=
                  std::string::npos,
              "audit embeds deterministic E-V13 sequential e-value validation");
        for (const auto& e : audit.entries) {
            CHECK(e.power_met && e.power_status == "POWER_OK",
                  "power calculation met: " + e.experiment_id + " " +
                      e.power_status);
            CHECK(e.required_n > 0 && e.achieved_power >= 0.80,
                  "required_n/achieved_power populated: " + e.experiment_id);
        }
        const EvPowerCalculation v1 =
            validate_ev_design_power(default_ev_design("E-V1"), 0.03);
        CHECK(v1.status == "POWER_OK" && v1.required_n == 3,
              "E-V1 deterministically requires n=3 at synthetic sd=0.03");
        CHECK(std::fabs(v1.achieved_power - 1.0) < 1e-6,
              "E-V1 achieved power at n=60 is ~1.0");
        const EvPowerCalculation e14 =
            validate_ev_design_power(default_ev_design("E-V14"), 0.03);
        CHECK(e14.required_n == 71 && e14.power_met,
              "E-V14 deterministically requires n=71 and n=80 passes");
        const EvPowerCalculation bad_sigma =
            validate_ev_design_power(default_ev_design("E-V1"), 0.20);
        CHECK(!bad_sigma.power_met &&
                  bad_sigma.status.rfind("RED:ev-design-underpowered-at-fixture:", 0) == 0,
              "too-large sigma negative control flags underpowered RED");
        const EvPowerCalculation zero = compute_ev_power(100, 0.0, 0.05, 0.80, 0.03);
        CHECK(zero.status == "NODATA:power-not-applicable:mde-zero" &&
                  !zero.power_met,
              "zero-mde compute_ev_power typed NODATA");
        const EvPowerCalculation bad_alpha = compute_ev_power(100, 0.05, 0.0, 0.80, 0.03);
        CHECK(bad_alpha.status == "NODATA:invalid-power-inputs" &&
                  !bad_alpha.power_met,
              "invalid alpha typed NODATA");
        const EvDesignRegistryAudit neg =
            audit_ev_design_registry("benchmarks/eval_v2/prereg", 0.20);
        CHECK(neg.power_red > 0 && neg.power_met_count < neg.power_checked,
              "audit with mutated sigma fixture flags power RED");
        for (const auto& e : canonical.entries) {
            if (e.experiment_id == "E-V10" || e.experiment_id == "E-V15") {
                CHECK(e.power_status == "NODATA:power-not-applicable:mde-zero",
                      "canonical mde=0 design power typed not applicable: " +
                          e.experiment_id);
            }
        }
    }
    return true;
}

bool test_ev_sequential_evalue_calculation() {
    using cyber::frontier::SequentialEdfl;
    using cyber::frontier::SequentialEdflConfig;
    const EvSequentialValidation r1 = run_ev13_sequential_evalue_validation();
    const EvSequentialValidation r2 = run_ev13_sequential_evalue_validation();
    CHECK(r1.result_sha256.size() == 64, "sequential validation sealed SHA-256");
    CHECK(r1.result_sha256 == r2.result_sha256,
          "sequential validation deterministic across runs");
    CHECK(r1.exact_paths == 2046, "exact enumeration covers every binary path");
    CHECK(r1.supermartingale_bound_holds && r1.exact_max_expected_e <= 1.0 + 1e-6,
          "exact null E[e_t] <= 1 (test-martingale property)");
    CHECK(r1.ville_bound_holds && r1.exact_false_stop_prob <= 0.05 + 1e-9,
          "exact Ville false-stop probability <= alpha");
    CHECK(r1.null_trials == 500 && r1.alt_trials == 500,
          "5-seed x 100-task deterministic fixture executed");
    CHECK(r1.null_stop_rate <= 0.10 && r1.null_ci_lo >= 0.0 &&
              r1.null_ci_hi <= 1.0 && r1.null_ci_lo <= r1.null_ci_hi,
          "null miscoverage CI computed honestly");
    CHECK(r1.alt_rejects > 0 && r1.alt_power > 0.5,
          "shifted alternative stream stops with power");
    CHECK(r1.alt_mean_stop_time > 0.0 && r1.alt_mean_stop_time < 100.0,
          "alternative stream stops before fixed cap");
    CHECK(r1.token_savings_alt > 0.0 && r1.token_savings > 0.0,
          "anytime-valid stopping saves tokens vs fixed cap");
    CHECK(r1.negative_control_trials == 500 && r1.negative_control_ok &&
              r1.negative_control_reject_rate <= 0.05,
          "inflated-boundary negative control does not reject");
    CHECK(r1.ok && r1.status.rfind("SEQUENTIAL_EV_VALID", 0) == 0,
          "sequential validation status typed valid: " + r1.status);
    EvSequentialValidation parsed;
    std::string why;
    CHECK(verify_ev_sequential_validation_json(
              serialize_ev_sequential_validation_json(r1), &parsed, &why),
          "sequential JSON verifies: " + why);
    CHECK(parsed.result_sha256 == r1.result_sha256,
          "sequential JSON round-trips result SHA");
    std::string tampered = serialize_ev_sequential_validation_json(r1);
    const auto pos = tampered.find("\"null_rejects\":");
    CHECK(pos != std::string::npos, "sequential JSON has null_rejects");
    const auto end = tampered.find_first_of("0123456789", pos);
    tampered[end] = tampered[end] == '9' ? '8' : '9';
    CHECK(!verify_ev_sequential_validation_json(tampered, nullptr, &why) &&
              why == "RED:ev-sequential-sha-mismatch",
          "tampered sequential validation JSON refused");

    /* Negative controls: invalid config and out-of-range/non-finite samples. */
    EvSequentialConfig bad = r1.config;
    bad.alpha = 0.0;
    const auto bad_res = run_ev13_sequential_evalue_validation(bad);
    CHECK(!bad_res.ok && bad_res.status == "NODATA:invalid-sequential-config",
          "invalid sequential config typed NODATA");
    EvSequentialConfig bad2 = r1.config;
    bad2.mu0 = 1.0;
    CHECK(!run_ev13_sequential_evalue_validation(bad2).ok,
          "mu0=1.0 rejected typed NODATA");
    SequentialEdflConfig sc;
    sc.mu0 = 0.5;
    sc.alpha = 0.05;
    SequentialEdfl edfl(sc);
    const uint64_t n0 = edfl.state().n;
    edfl.observe(1.5);
    edfl.observe(-0.1);
    edfl.observe(std::numeric_limits<double>::quiet_NaN());
    CHECK(edfl.state().n == n0 && edfl.state().e_value == 1.0,
          "out-of-range/non-finite samples do not advance e-process state");
    return true;
}

bool test_ev_decision_rules() {
    auto held_observation = [](const EvDesign& d) {
        EvObservation o;
        o.seeds_present = d.min_seeds;
        switch (d.rule_kind) {
            case EvRuleKind::PairedDeltaCi:
                o.metric_delta = d.mde + 0.01;
                o.ci_lo = 0.001;
                o.ci_hi = d.mde + 0.02;
                break;
            case EvRuleKind::VarianceDecomposition:
                o.harness_variance = 0.4;
                o.model_variance = 0.1;
                break;
            case EvRuleKind::GateCount:
                o.gates_passed = d.gates_total;
                o.gates_total = d.gates_total;
                break;
            case EvRuleKind::PerClass:
                o.per_class_deltas.assign(d.experiment_id == "E-V16" ? 8 : 2,
                                          d.mde + 0.01);
                break;
            case EvRuleKind::ContaminationAuc:
                o.auc = 0.50;
                break;
            case EvRuleKind::Portfolio:
                o.metric_delta = d.mde + 0.01;
                o.time_ratio = 1.1;
                o.min_ablation_drop = 0.04;
                break;
            case EvRuleKind::RhoMeasured:
                o.rho_measured = true;
                break;
            case EvRuleKind::Miscoverage:
                o.miscoverage = 0.03;
                o.miscoverage_delta = 0.05;
                o.miscoverage_ci_lo = 0.01;
                o.miscoverage_ci_hi = 0.045;
                o.token_savings = 0.2;
                break;
            case EvRuleKind::Absent:
                break;
        }
        return o;
    };

    for (const std::string& id : supported_experiments()) {
        const EvDesign d = default_ev_design(id);
        const EvDecision held = evaluate_ev_decision(d, held_observation(d));
        CHECK(held.ok && held.verdict == "HELD",
              "decision rule holds on a valid observation: " + id + " -> " +
                  held.reason);

        /* One cut per rule kind: the kill line must fire, never a soft pass. */
        EvObservation cut = held_observation(d);
        switch (d.rule_kind) {
            case EvRuleKind::PairedDeltaCi:
                cut.metric_delta = d.mde - 0.01;
                cut.ci_lo = -0.02;
                cut.ci_hi = 0.01;
                break;
            case EvRuleKind::VarianceDecomposition:
                cut.harness_variance = 0.1;
                cut.model_variance = 0.4;
                break;
            case EvRuleKind::GateCount:
                cut.gates_passed = d.gates_total - 1;
                break;
            case EvRuleKind::PerClass:
                cut.per_class_deltas.back() = d.mde - 0.01;
                break;
            case EvRuleKind::ContaminationAuc:
                cut.auc = 0.70;
                break;
            case EvRuleKind::Portfolio:
                cut.time_ratio = 1.5;
                break;
            case EvRuleKind::RhoMeasured:
                cut.rho_measured = false;
                break;
            case EvRuleKind::Miscoverage:
                cut.miscoverage = 0.09;
                cut.miscoverage_ci_lo = 0.06;
                cut.miscoverage_ci_hi = 0.12;
                break;
            case EvRuleKind::Absent:
                break;
        }
        const EvDecision killed = evaluate_ev_decision(d, cut);
        CHECK(!killed.ok && killed.verdict == "KILLED" &&
                  killed.reason.rfind("RED:kill-line-fired:", 0) == 0,
              "kill line fires on a violated observation: " + id + " -> " +
                  killed.reason);

        /* Fail-closed inputs are typed, not silently scored. */
        EvObservation short_seeds = held_observation(d);
        short_seeds.seeds_present = d.min_seeds - 1;
        CHECK(evaluate_ev_decision(d, short_seeds).reason == "NODATA:insufficient-seeds",
              "short seed distribution is NODATA: " + id);
        EvObservation leak = held_observation(d);
        leak.contamination_leaks = 1;
        CHECK(evaluate_ev_decision(d, leak).verdict == "RED:contaminated-run",
              "contaminated run is RED before scoring: " + id);
        CHECK(evaluate_ev_decision(d, EvObservation{}).verdict.rfind("NODATA:", 0) == 0,
              "missing observation is typed NODATA: " + id);
    }

    /* Pooled-only reporting hides a class regression. */
    {
        const EvDesign d = default_ev_design("E-V16");
        EvObservation o;
        o.seeds_present = d.min_seeds;
        o.per_class_deltas.assign(8, d.mde + 0.01);
        o.pooled_only = true;
        const EvDecision dec = evaluate_ev_decision(d, o);
        CHECK(!dec.ok && dec.verdict == "KILLED" &&
                  dec.reason.find("pooled-only") != std::string::npos,
              "pooled-only masking is killed");
    }
    /* A lenient post-hoc miscoverage target cannot replace the sealed one. */
    {
        const EvDesign d = default_ev_design("E-V13");
        EvObservation o;
        o.seeds_present = d.min_seeds;
        o.miscoverage = 0.04;
        o.miscoverage_delta = 0.50;
        o.miscoverage_ci_lo = 0.02;
        o.miscoverage_ci_hi = 0.07;
        o.token_savings = 0.2;
        CHECK(evaluate_ev_decision(d, o).reason == "NODATA:miscoverage-delta-mismatch",
              "post-hoc miscoverage delta is refused");
        /* CI-based kill/abstain semantics: lower bound > delta kills, upper
         * bound > delta with lower <= delta is typed inconclusive, and zero
         * token savings kills. */
        EvObservation ci_kill;
        ci_kill.seeds_present = d.min_seeds;
        ci_kill.miscoverage = 0.09;
        ci_kill.miscoverage_delta = 0.05;
        ci_kill.miscoverage_ci_lo = 0.06;
        ci_kill.miscoverage_ci_hi = 0.13;
        ci_kill.token_savings = 0.2;
        CHECK(evaluate_ev_decision(d, ci_kill).verdict == "KILLED",
              "miscoverage CI lower bound > delta fires kill line");
        EvObservation ci_inconclusive;
        ci_inconclusive.seeds_present = d.min_seeds;
        ci_inconclusive.miscoverage = 0.045;
        ci_inconclusive.miscoverage_delta = 0.05;
        ci_inconclusive.miscoverage_ci_lo = 0.03;
        ci_inconclusive.miscoverage_ci_hi = 0.06;
        ci_inconclusive.token_savings = 0.2;
        CHECK(evaluate_ev_decision(d, ci_inconclusive).verdict ==
                  "NODATA:miscoverage-ci-inconclusive",
              "miscoverage CI crossing delta is typed inconclusive");
        EvObservation no_savings = ci_inconclusive;
        no_savings.miscoverage_ci_hi = 0.045;
        no_savings.token_savings = 0.0;
        CHECK(evaluate_ev_decision(d, no_savings).verdict == "KILLED",
              "zero token savings fires E-V13 kill line");
        EvObservation no_ci = ci_inconclusive;
        no_ci.miscoverage_ci_lo = cyber::experiment::kNoExperimentMeasurement;
        no_ci.miscoverage_ci_hi = cyber::experiment::kNoExperimentMeasurement;
        CHECK(evaluate_ev_decision(d, no_ci).verdict ==
                  "NODATA:observation-absent:miscoverage-ci",
              "missing miscoverage CI is typed NODATA, never a soft pass");
    }
    return true;
}

bool test_canary_nontautology_proof() {
    const auto proofs = run_canary_nontautology_battery();
    CHECK(proofs.size() == 14, "14 non-tautology proofs");
    for (const auto& p : proofs) {
        CHECK(p.nontautological, "canary is non-tautological: " + p.canary_id);
        CHECK(p.status == "NON_TAUTOLOGICAL", "status is typed: " + p.canary_id);
        CHECK(p.gate_active_trips, "production gate trips the canary");
        CHECK(p.clean_control_passed, "clean control accepted by the same gate");
        CHECK(p.normal_token == p.expected_token, "normal token is the expected token");
        CHECK(!p.clean_control_token.empty() &&
                  p.clean_control_token != p.expected_token,
              "clean-control token differs from expected: " + p.canary_id);
        CHECK(p.proof_sha256.size() == 64, "proof sealed with SHA-256");
        CanaryNonTautologyProof parsed;
        std::string why;
        CHECK(verify_canary_nontautology_json(
                  serialize_canary_nontautology_json(p), &parsed, &why),
              "proof JSON verifies: " + why);
        CHECK(parsed.proof_sha256 == p.proof_sha256, "proof round-trips SHA");
        std::string tampered = serialize_canary_nontautology_json(p);
        const auto pos = tampered.find("\"clean_control_token\":\"");
        CHECK(pos != std::string::npos, "proof JSON has clean-control token");
        tampered[pos + std::string("\"clean_control_token\":\"").size()] = 'X';
        CHECK(!verify_canary_nontautology_json(tampered, nullptr, &why) &&
                  why == "RED:nontautology-sha-mismatch",
              "tampered proof is refused");
    }
    const auto unknown = prove_canary_nontautology("CW_38_99");
    CHECK(!unknown.nontautological &&
              unknown.status == "NODATA:unknown-canary:CW_38_99",
          "unknown canary is typed NODATA, never a pass");
    return true;
}

} // namespace

int main() {
    run_test("eight_property_experiment_receipt", test_eight_property_experiment_receipt);
    run_test("five_level_proof_ladder", test_five_level_proof_ladder);
    run_test("canary_real_gates_and_regression_fault",
             test_canary_real_gates_and_regression_fault);
    run_test("prereg_fixtures", test_prereg_fixtures);
    run_test("ev_design_registry", test_ev_design_registry);
    run_test("ev_decision_rules", test_ev_decision_rules);
    run_test("ev_sequential_evalue_calculation",
             test_ev_sequential_evalue_calculation);
    run_test("canary_nontautology_proof", test_canary_nontautology_proof);
    std::cout << "test_plan38_receipt_ladder: " << g_passed << " passed, "
              << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
