#include "cyber/experiment_validation.hpp"

#include "scratch_root.hpp"

#include <cmath>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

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

std::string hex(char c) { return std::string(64, c); }

std::string valid_prereg_toml(const std::string& exp = "E-V1",
                              const std::string& seeds = "[101, 202, 303]") {
    std::string s;
    s += "experiment_id = \"" + exp + "\"\n";
    s += "plan16_id = \"EXP-19\"\n";
    s += "hypothesis = \"harness loop improves pass rate over matched control\"\n";
    s += "primary_metric = \"resolve_rate\"\n";
    s += "direction = \"higher_is_better\"\n";
    s += "mde = 0.05\n";
    s += "alpha = 0.05\n";
    s += "power = 0.80\n";
    s += "holm_family = \"F1\"\n";
    s += "n_tasks = 60\n";
    s += "seeds = " + seeds + "\n";
    s += "control_id = \"raw_open_loop\"\n";
    s += "fixture_sha256 = \"NODATA:fixture-absent\"\n";
    s += "grader_sha256 = \"" + hex('b') + "\"\n";
    s += "kill_line = \"harness_var <= model_var\"\n";
    s += "retire_cond = \"simplify closed loop for task class\"\n";
    return s;
}

bool test_prereg_parse_and_digest() {
    const std::string toml = valid_prereg_toml();
    const auto p1 = parse_prereg_toml(toml);
    CHECK(p1.ok, "valid prereg.toml parses");
    CHECK(p1.spec.experiment_id == "E-V1", "experiment id parsed");
    CHECK(p1.spec.plan16_id == "EXP-19", "plan16 id parsed");
    CHECK(p1.spec.seeds.size() == 3 && p1.spec.seeds[0] == 101 &&
              p1.spec.seeds[2] == 303, "seeds parsed");
    CHECK(std::fabs(p1.spec.mde - 0.05) < 1e-12, "mde parsed");
    const std::string canon1 = prereg_canonical_json(p1.spec);
    const std::string canon2 = prereg_canonical_json(p1.spec);
    CHECK(canon1 == canon2, "canonical JSON deterministic");
    CHECK(canon1.find("\"experiment_id\":\"E-V1\"") != std::string::npos,
          "canonical JSON carries experiment id");
    CHECK(prereg_digest(p1.spec) == prereg_digest(p1.spec), "digest deterministic");
    CHECK(prereg_digest(p1.spec).size() == 64, "digest is SHA-256 hex");

    auto p2 = parse_prereg_toml(toml);
    CHECK(p2.ok && prereg_digest(p2.spec) == prereg_digest(p1.spec),
          "reparse yields identical digest");

    /* Fail closed cases. */
    auto missing = parse_prereg_toml("experiment_id = \"E-V1\"\n");
    CHECK(!missing.ok && missing.reason.rfind("NODATA:prereg-field-absent:", 0) == 0,
          "missing required fields rejected");

    auto unknown = parse_prereg_toml(toml + "mystery_key = 1\n");
    CHECK(!unknown.ok && unknown.reason.rfind("RED:prereg-unknown-key:", 0) == 0,
          "unknown key rejected");

    auto one_seed = parse_prereg_toml(valid_prereg_toml("E-V1", "[101]"));
    CHECK(!one_seed.ok && one_seed.reason == "NODATA:insufficient-seeds",
          "single seed prereg rejected");

    auto bad_dir = parse_prereg_toml(
        [&]() {
            std::string t = valid_prereg_toml();
            const auto pos = t.find("higher_is_better");
            t.replace(pos, std::string("higher_is_better").size(), "sideways");
            return t;
        }());
    CHECK(!bad_dir.ok && bad_dir.reason.rfind("RED:invalid-direction:", 0) == 0,
          "invalid direction rejected");

    auto bad_fixture = parse_prereg_toml(
        [&]() {
            std::string t = valid_prereg_toml();
            const auto pos = t.find("NODATA:fixture-absent");
            t.replace(pos, std::string("NODATA:fixture-absent").size(), "not-a-sha");
            return t;
        }());
    CHECK(!bad_fixture.ok && bad_fixture.reason == "RED:invalid-fixture-sha256",
          "invalid fixture digest rejected");

    const auto def = default_prereg_spec("E-V1");
    std::string dr;
    CHECK(validate_prereg_spec(def, &dr), "default prereg spec is valid");
    CHECK(def.fixture_sha256 == "NODATA:fixture-absent",
          "default spec records fixture absence, never fabricates a hash");

    const auto missing_file = load_prereg_file("/nonexistent/prereg.toml");
    CHECK(!missing_file.ok && missing_file.reason.rfind("NODATA:prereg-file-unreadable:", 0) == 0,
          "missing prereg file rejected");
    return true;
}

bool test_run_ev_probe_determinism_and_sha() {
    const auto p = parse_prereg_toml(valid_prereg_toml());
    CHECK(p.ok, "prereg parses");
    const auto r1 = run_validation_experiment("E-V1", p.spec, "unit-test:artifact");
    const auto r2 = run_validation_experiment("E-V1", p.spec, "unit-test:artifact");
    CHECK(r1.ok && r2.ok, "E-V1 probe executes");
    CHECK(r1.on_by_seed.size() == 3 && r1.off_by_seed.size() == 3,
          "three seeds executed");
    CHECK(r1.on_by_seed == r2.on_by_seed && r1.off_by_seed == r2.off_by_seed,
          "probe metrics deterministic across runs");
    CHECK(r1.receipt.verdict == r2.receipt.verdict, "verdict deterministic");
    CHECK(r1.receipt.metric_on == r2.receipt.metric_on &&
              r1.receipt.metric_delta == r2.receipt.metric_delta,
          "paired statistics deterministic");
    CHECK(r1.receipt.prereg_digest == prereg_digest(p.spec), "receipt binds prereg digest");
    CHECK(r1.receipt.seeds_expected == 3 && r1.receipt.seeds_present == 3,
          "seed counts recorded");
    CHECK(r1.receipt.proof_level == ProofLevel::SchemaOnly, "probe stays N0 schema only");
    CHECK(r1.receipt.label == "MODEL", "local probe labelled MODEL");
    CHECK(r1.receipt.surface_c_hidden_tests_passed.has_value() &&
              !*r1.receipt.surface_c_hidden_tests_passed,
          "surface C reported honestly as false for synthetic probe");
    CHECK(r1.receipt.surface_a_accepted.has_value() &&
              r1.receipt.surface_b_bound.has_value(),
          "surfaces A/B reported separately");
    CHECK(std::isfinite(r1.receipt.ci_lo) && std::isfinite(r1.receipt.ci_hi) &&
              r1.receipt.ci_lo <= r1.receipt.ci_hi,
          "paired CI computed");
    CHECK(std::isfinite(r1.receipt.p_value) && r1.receipt.p_value >= 0.0 &&
              r1.receipt.p_value <= 1.0,
          "paired permutation p-value computed");
    CHECK(r1.receipt.holm_adjusted_alpha == 0.05, "single-cell Holm alpha unchanged");
    CHECK(validate_validation_receipt(r1.receipt).ok, "sealed probe receipt validates");
    CHECK(r1.receipt.receipt_sha256.size() == 64 &&
              r1.receipt.receipt_sha256 != r1.receipt.payload_sha256,
          "receipt and payload SHAs sealed");
    CHECK(validate_validation_receipt(r1.receipt).ok, "validate passes");

    /* E-V2 effective-context probe also runs. */
    std::string t2 = valid_prereg_toml("E-V2");
    const auto pos = t2.find("EXP-19");
    t2.replace(pos, 6, "EXP-20");
    const auto p2 = parse_prereg_toml(t2);
    CHECK(p2.ok, "E-V2 prereg parses");
    const auto r_ev2 = run_validation_experiment("E-V2", p2.spec, "unit-test:artifact");
    CHECK(r_ev2.ok && validate_validation_receipt(r_ev2.receipt).ok,
          "E-V2 effective-context probe runs and seals");
    CHECK(std::fabs(r_ev2.receipt.metric_on - 1.0) < 1e-12 &&
              std::fabs(r_ev2.receipt.metric_off - 0.0) < 1e-12,
          "E-V2 prefix stability differential measured");

    /* Unknown experiment -> typed error. */
    const auto bad = run_validation_experiment("E-V99", default_prereg_spec("E-V99"),
                                               "unit-test:artifact");
    CHECK(!bad.ok && bad.reason == "NODATA:unknown-experiment:E-V99",
          "unknown experiment rejected with typed NODATA");

    /* Prereg id mismatch -> typed error. */
    const auto mismatch = run_validation_experiment("E-V1", p2.spec, "unit-test:artifact");
    CHECK(!mismatch.ok &&
              mismatch.reason.rfind("RED:prereg-experiment-mismatch:", 0) == 0,
          "prereg/experiment mismatch rejected");
    return true;
}

bool test_eight_property_validator() {
    const auto p = parse_prereg_toml(valid_prereg_toml());
    const auto run = run_validation_experiment("E-V1", p.spec, "unit-test:artifact");
    CHECK(run.ok, "base receipt produced");
    const ValidationReceipt base = run.receipt;
    CHECK(validate_validation_receipt(base).ok, "base 8-property receipt valid");

    auto check_bad = [&](const ValidationReceipt& r, const std::string& reason,
                         const char* label) -> bool {
        const auto v = validate_validation_receipt(r);
        if (v.ok || v.reason != reason) {
            std::cerr << "  [" << label << "] expected=" << reason
                      << " got=" << (v.ok ? "OK" : v.reason) << "\n";
            return false;
        }
        return true;
    };

    /* Property 1: pre-sealed claim. */
    {
        ValidationReceipt r = base;
        r.prereg_digest.clear();
        CHECK(check_bad(r, "NODATA:prereg-digest-absent", "prereg digest"), "p1 absent");
        r = base;
        r.run_ts_ns = r.seal_ts_ns;
        CHECK(check_bad(r, "RED:timestamp-order-invalid", "timestamp order"),
              "p1 timestamp order");
    }
    /* Property 2: producer != judge. */
    {
        ValidationReceipt r = base;
        r.judge_plane = r.producer_plane;
        CHECK(check_bad(r, "RED:producer-is-judge", "producer==judge"), "p2 self review");
        r = base;
        r.judge_plane.clear();
        CHECK(check_bad(r, "NODATA:producer-judge-absent", "producer/judge absent"),
              "p2 absent");
    }
    /* Property 3: matched control. */
    {
        ValidationReceipt r = base;
        r.matched_baseline_id.clear();
        CHECK(check_bad(r, "NODATA:matched-control-absent", "matched control"), "p3 empty");
        r = base;
        r.matched_baseline_id = "NODATA:no-control";
        CHECK(check_bad(r, "NODATA:matched-control-absent", "matched control nodata"),
              "p3 nodata");
    }
    /* Property 4: full seed distribution. */
    {
        ValidationReceipt r = base;
        r.seeds = {101ULL};
        r.seeds_expected = 1;
        r.seeds_present = 1;
        CHECK(check_bad(r, "NODATA:insufficient-seeds", "single seed"), "p4 single seed");
        r = base;
        r.seeds_present = 2;
        CHECK(check_bad(r, "NODATA:seed-missing", "seed missing"), "p4 missing seed");
    }
    /* Property 5: provenance / REFORMS. */
    {
        ValidationReceipt r = base;
        r.code_sha256.clear();
        CHECK(check_bad(r, "NODATA:provenance-hash-absent", "code sha"), "p5 hash absent");
        r = base;
        r.training_cutoff = "NODATA:unknown";
        CHECK(check_bad(r, "NODATA:training-cutoff-absent", "training cutoff"),
              "p5 cutoff");
        r = base;
        r.contamination_probe.clear();
        CHECK(check_bad(r, "NODATA:contamination-probe-absent", "contamination"),
              "p5 contamination");
    }
    /* Property 6: surface A/B/C separate. */
    {
        ValidationReceipt r = base;
        r.surface_a_accepted = std::nullopt;
        CHECK(check_bad(r, "NODATA:surface-a-absent", "surface a"), "p6 surface a");
        r = base;
        r.surface_b_bound = std::nullopt;
        CHECK(check_bad(r, "NODATA:surface-b-absent", "surface b"), "p6 surface b");
        r = base;
        r.surface_c_hidden_tests_passed = std::nullopt;
        CHECK(check_bad(r, "NODATA:surface-c-absent", "surface c"), "p6 surface c");
    }
    /* Property 7: correction honesty. */
    {
        ValidationReceipt r = base;
        r.correction_tag.clear();
        CHECK(check_bad(r, "NODATA:correction-tag-absent", "correction absent"),
              "p7 absent");
        r = base;
        r.correction_tag = "MODEL";
        r.proof_level = ProofLevel::RerunSameBinary;
        CHECK(check_bad(r, "NODATA:model-self-review-not-proof", "MODEL promoted"),
              "p7 model never proof");
        r = base;
        r.correction_tag = "EXTERNALLY_CORRECTED";
        r.proof_level = ProofLevel::RerunSameBinary;
        seal_validation_receipt(r);
        CHECK(validate_validation_receipt(r).ok,
              "externally corrected receipt can carry promoted proof level");
    }
    /* Property 8: fresh-process persistence. */
    {
        ValidationReceipt r = base;
        r.artifact_path = "NODATA:persisted-artifact-absent";
        CHECK(check_bad(r, "NODATA:persisted-artifact-absent", "artifact absent"),
              "p8 artifact absent");
        r = base;
        r.fresh_process_verified = false;
        CHECK(check_bad(r, "NODATA:fresh-process-verify-absent", "fresh verify"),
              "p8 fresh verify");
    }
    /* Hash tamper rejection. */
    {
        ValidationReceipt r = base;
        r.payload_sha256[0] = (r.payload_sha256[0] == 'a') ? 'b' : 'a';
        CHECK(check_bad(r, "RED:payload-sha-mismatch", "payload tamper"), "payload tamper");
        r = base;
        r.receipt_sha256[0] = (r.receipt_sha256[0] == 'a') ? 'b' : 'a';
        CHECK(check_bad(r, "RED:receipt-sha-mismatch", "receipt tamper"), "receipt tamper");
    }
    /* JSON round-trip + fresh parse verify (persisted only, no struct reuse). */
    {
        const std::string json = serialize_validation_receipt_json(base);
        ValidationReceipt parsed;
        const auto chk = verify_validation_receipt_json(json, &parsed);
        CHECK(chk.ok, "fresh JSON verify accepts persisted receipt");
        CHECK(parsed.receipt_sha256 == base.receipt_sha256 &&
                  parsed.payload_sha256 == base.payload_sha256,
              "parsed hashes match");
        std::string tampered = json;
        const auto pos = tampered.find("\"verdict\":\"HELD\"");
        CHECK(pos != std::string::npos, "json contains verdict");
        tampered.replace(pos, std::string("\"verdict\":\"HELD\"").size(),
                         "\"verdict\":\"KILLED\"");
        const auto bad = verify_validation_receipt_json(tampered);
        CHECK(!bad.ok && bad.reason == "RED:payload-sha-mismatch",
              "tampered persisted JSON rejected");
    }
    return true;
}

bool test_canary_battery() {
    const auto all = run_canary_battery();
    CHECK(all.size() == 14, "14 canaries in battery");
    std::vector<std::string> ids;
    for (const auto& r : all) {
        CHECK(r.tripped_as_expected, "canary must trip expected token");
        CHECK(r.observed_token == r.expected_token, "observed token matches expected");
        CHECK(r.receipt_sha256.size() == 64 && r.build_sha256.size() == 64,
              "canary sealed with SHAs");
        CHECK(r.canary_id.rfind("CW_38_", 0) == 0, "canary id namespace");
        ids.push_back(r.canary_id);
        const std::string json = serialize_canary_json(r);
        CHECK(json.find(r.receipt_sha256) != std::string::npos,
              "canary JSON carries receipt SHA");
    }
    CHECK(ids.front() == "CW_38_01" && ids.back() == "CW_38_14",
          "canary ids ordered CW_38_01..14");

    CanaryResult one;
    std::string err;
    CHECK(run_canary("CW_38_04", &one, &err) && one.tripped_as_expected,
          "single canary lookup works");
    CanaryResult unknown;
    CHECK(!run_canary("CW_38_99", &unknown, &err), "unknown canary refused");
    CHECK(err == "NODATA:unknown-canary:CW_38_99", "unknown canary typed error");
    return true;
}

bool test_replication_ladder_no_fake_promotion() {
    /* Default/no evidence: never promoted. */
    {
        const auto r = evaluate_replication({}, ProofLevel::SchemaOnly, 123);
        CHECK(r.awarded_level == ProofLevel::SchemaOnly, "default stays N0");
        CHECK(r.status == "NODATA:replication-not-collected", "default typed NODATA");
        CHECK(r.replication_sha256.size() == 64, "replication receipt sealed");
    }
    /* Request N5 with no evidence: no fake promotion. */
    {
        const auto r = evaluate_replication({}, ProofLevel::MechanismAndPublicNegatives, 123);
        CHECK(r.awarded_level == ProofLevel::SchemaOnly, "no evidence -> N0");
        CHECK(r.status == "NODATA:replication-not-collected", "no evidence typed NODATA");
    }
    ReplicationEvidence ev;
    ev.parent_run_sha256 = hex('a');
    ev.producer_id = "producer-session-a";
    ev.replicator_id = "replicator-session-b";
    ev.parent_build_sha256 = hex('c');
    ev.build_sha256 = hex('c');
    ev.fresh_process_verify_pass = true;

    /* N1 requires fresh same-binary verify. */
    {
        ReplicationEvidence missing = ev;
        missing.fresh_process_verify_pass = false;
        const auto r = evaluate_replication(missing, ProofLevel::RerunSameBinary, 123);
        CHECK(r.awarded_level == ProofLevel::SchemaOnly, "missing fresh verify stays N0");
    }
    {
        const auto r = evaluate_replication(ev, ProofLevel::RerunSameBinary, 123);
        CHECK(r.awarded_level == ProofLevel::RerunSameBinary, "N1 awarded with evidence");
        CHECK(r.status == "PROMOTED:RERUN_SAME_BINARY", "N1 status promoted");
    }
    /* Requesting N4 with only N1 evidence awards N1 and flags insufficiency. */
    {
        const auto r = evaluate_replication(ev, ProofLevel::ExternalTasks, 123);
        CHECK(r.awarded_level == ProofLevel::RerunSameBinary, "capped at supported level");
        CHECK(r.status.rfind("NODATA:proof-level-evidence-insufficient:awarded=RERUN_SAME_BINARY", 0) == 0,
              "insufficient evidence typed");
    }
    /* Same host cannot earn N2. */
    {
        ReplicationEvidence same_host = ev;
        same_host.parent_host_id = "host-1";
        same_host.host_id = "host-1";
        const auto r = evaluate_replication(same_host, ProofLevel::RerunIndependentHost, 123);
        CHECK(r.awarded_level == ProofLevel::RerunSameBinary, "same host stops at N1");
    }
    /* Full ladder stepwise. */
    ReplicationEvidence full = ev;
    full.parent_host_id = "host-1";
    full.host_id = "host-2";
    full.parent_judge_sha256 = hex('d');
    full.judge_sha256 = hex('e');
    full.agrees_in_ci = true;
    full.external_tasks_post_cutoff = true;
    full.external_task_count = 20;
    full.mechanism_check_pass = true;
    full.negative_results_logged = true;
    {
        const auto n2 = evaluate_replication(full, ProofLevel::RerunIndependentHost, 123);
        CHECK(n2.awarded_level == ProofLevel::RerunIndependentHost,
              "N2 awarded with independent host");
        const auto n3 = evaluate_replication(full, ProofLevel::Reimplemented, 123);
        CHECK(n3.awarded_level == ProofLevel::Reimplemented,
              "N3 awarded with independent judge agreeing");
        const auto n4 = evaluate_replication(full, ProofLevel::ExternalTasks, 123);
        CHECK(n4.awarded_level == ProofLevel::ExternalTasks,
              "N4 awarded with post-cutoff external tasks");
        const auto n5 = evaluate_replication(full, ProofLevel::MechanismAndPublicNegatives, 123);
        CHECK(n5.awarded_level == ProofLevel::MechanismAndPublicNegatives,
              "N5 awarded with mechanism check and public negatives");
        CHECK(n5.status == "PROMOTED:MECHANISM_AND_PUBLIC_NEGATIVES", "N5 status");
        const std::string json = serialize_replication_receipt_json(n5);
        ReplicationReceipt parsed;
        std::string reason;
        CHECK(verify_replication_receipt_json(json, &parsed, &reason),
              "replication receipt JSON verifies");
        CHECK(parsed.replication_sha256 == n5.replication_sha256, "replication sha matches");
        std::string tampered = json;
        const auto pos = tampered.find("\"external_task_count\":20");
        CHECK(pos != std::string::npos, "json carries external_task_count");
        tampered.replace(pos, std::string("\"external_task_count\":20").size(),
                         "\"external_task_count\":21");
        CHECK(!verify_replication_receipt_json(tampered, &parsed, &reason) &&
                  reason == "RED:replication-sha-mismatch",
              "tampered replication receipt rejected");

        ReplicationEvidence no_ext = full;
        no_ext.external_task_count = 0;
        const auto n4b = evaluate_replication(no_ext, ProofLevel::ExternalTasks, 123);
        CHECK(n4b.awarded_level == ProofLevel::Reimplemented,
              "zero external tasks cannot earn N4");

        ReplicationEvidence no_neg = full;
        no_neg.negative_results_logged = false;
        const auto n5b = evaluate_replication(no_neg, ProofLevel::MechanismAndPublicNegatives, 123);
        CHECK(n5b.awarded_level == ProofLevel::ExternalTasks,
              "missing public negatives cannot earn N5");
    }
    /* Self replication is refused. */
    {
        ReplicationEvidence self = full;
        self.replicator_id = self.producer_id;
        const auto r = evaluate_replication(self, ProofLevel::RerunSameBinary, 123);
        CHECK(r.awarded_level == ProofLevel::SchemaOnly, "self replication stays N0");
        CHECK(r.status == "RED:self-replication-forbidden", "self replication RED");
    }
    /* Proof level parse aliases. */
    CHECK(parse_proof_level("N0_SCHEMA_ONLY") == ProofLevel::SchemaOnly, "parse N0");
    CHECK(parse_proof_level("RERUN_SAME_BINARY") == ProofLevel::RerunSameBinary, "parse N1");
    CHECK(parse_proof_level("N5") == ProofLevel::MechanismAndPublicNegatives, "parse N5 alias");
    CHECK(!parse_proof_level("N9").has_value(), "unknown proof level rejected");
    return true;
}

bool test_stats_and_holm() {
    const auto st = paired_statistics({1.0, 0.8, 0.9}, {0.5, 0.4, 0.3});
    CHECK(std::isfinite(st.mean_delta) && st.mean_delta > 0.0, "paired mean delta");
    CHECK(st.ci_lo <= st.mean_delta && st.mean_delta <= st.ci_hi, "CI contains mean");
    CHECK(st.p_value > 0.0 && st.p_value <= 1.0, "permutation p-value in range");
    const auto bad = paired_statistics({1.0}, {0.5});
    CHECK(std::isnan(bad.mean_delta), "single seed yields no paired stats");
    CHECK(std::fabs(holm_adjusted_alpha(0.05, 5) - 0.01) < 1e-12, "Holm alpha / cells");
    const auto adj = holm_adjust_pvalues({0.01, 0.04, 0.03});
    CHECK(std::fabs(adj[0] - 0.03) < 1e-12 && std::fabs(adj[1] - 0.06) < 1e-12 &&
              std::fabs(adj[2] - 0.06) < 1e-12,
          "Holm step-down adjusted p-values");
    return true;
}

bool test_wal_persistence() {
    test_support::ScratchRoot scratch;
    const std::string db_path = (scratch / "frontier.db").string();
    cyber::storage::FrontierWalStore wal;
    std::string err;
    CHECK(wal.open(db_path, false, &err), "scratch WAL opens");

    const auto p = parse_prereg_toml(valid_prereg_toml());
    CHECK(p.ok, "prereg parses");
    std::string sha;
    CHECK(persist_prereg_record(wal, p.spec, &sha, &err), "prereg persisted");
    CHECK(sha.size() == 64, "prereg WAL SHA returned");

    const auto run = run_validation_experiment("E-V1", p.spec, "wal:test");
    CHECK(run.ok, "probe runs");
    CHECK(persist_validation_receipt(wal, run.receipt, &sha, &err),
          "validation receipt persisted");
    CHECK(wal.row_count("validation_runs", &err) == 2, "two validation_runs rows");
    CHECK(wal.verify_chain("validation_runs", &err), "validation_runs chain valid");

    const auto canaries = run_canary_battery();
    CHECK(!canaries.empty(), "canary battery non-empty");
    for (const auto& c : canaries) {
        CHECK(persist_canary_result(wal, c, &sha, &err), "canary result persisted");
    }
    CHECK(wal.row_count("canary_results", &err) == 14, "fourteen canary_results rows");
    CHECK(wal.verify_chain("canary_results", &err), "canary_results chain valid");

    ReplicationEvidence ev;
    ev.parent_run_sha256 = run.receipt.receipt_sha256;
    ev.producer_id = "L5_validation_probe";
    ev.replicator_id = "external-replicator";
    ev.parent_build_sha256 = run.receipt.harness_sha256;
    ev.build_sha256 = run.receipt.harness_sha256;
    ev.fresh_process_verify_pass = true;
    const auto rep = evaluate_replication(ev, ProofLevel::RerunSameBinary, 123);
    CHECK(persist_replication_receipt(wal, rep, &sha, &err), "replication persisted");
    CHECK(wal.row_count("replication_receipts", &err) == 1, "one replication row");
    CHECK(wal.verify_chain("replication_receipts", &err), "replication chain valid");

    const auto vrows = wal.read_receipts("validation_runs", 8, &err);
    CHECK(!vrows.empty(), "validation rows readable");
    bool saw_validation_receipt = false;
    for (const auto& row : vrows) {
        if (row.payload_json.find("\"schema\":\"cyber.experiment_validation.v1\"") !=
            std::string::npos) {
            ValidationReceipt parsed;
            const auto chk = verify_validation_receipt_json(row.payload_json, &parsed);
            CHECK(chk.ok, "WAL-persisted validation receipt re-verifies");
            CHECK(parsed.receipt_sha256 == run.receipt.receipt_sha256,
                  "WAL receipt SHA matches");
            saw_validation_receipt = true;
        }
    }
    CHECK(saw_validation_receipt, "validation receipt found in WAL");

    const auto crows = wal.read_receipts("canary_results", 1, &err);
    CHECK(crows.size() == 1 &&
              crows[0].payload_json.find("CW_38_14") != std::string::npos,
          "newest canary WAL row readable");

    const auto rrows = wal.read_receipts("replication_receipts", 2, &err);
    CHECK(rrows.size() == 1, "replication row readable");
    ReplicationReceipt rparsed;
    std::string rreason;
    CHECK(verify_replication_receipt_json(rrows[0].payload_json, &rparsed, &rreason),
          "WAL replication receipt verifies");
    CHECK(rparsed.awarded_level == ProofLevel::RerunSameBinary, "WAL proof level N1");
    wal.close();
    return true;
}

} // namespace

int main() {
    run_test("prereg_parse_and_digest", test_prereg_parse_and_digest);
    run_test("run_ev_probe_determinism_and_sha", test_run_ev_probe_determinism_and_sha);
    run_test("eight_property_validator", test_eight_property_validator);
    run_test("canary_battery", test_canary_battery);
    run_test("replication_ladder_no_fake_promotion", test_replication_ladder_no_fake_promotion);
    run_test("stats_and_holm", test_stats_and_holm);
    run_test("wal_persistence", test_wal_persistence);
    std::cout << "SUMMARY passed=" << g_passed << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
