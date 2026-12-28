/*
 * Plan 25 §11 assumption ledger tests (Gnostic Physics Program).
 *
 * Build in a private build directory:
 *   make BUILD_DIR=/tmp/opencode/r85/build -j4 \
 *       /tmp/opencode/r85/build/test_plan25_assumption_ledger
 *   /tmp/opencode/r85/build/test_plan25_assumption_ledger
 */

#include "cyber/physics.hpp"

#include <cmath>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

namespace {

using cyber::physics::AssumptionLedger;
using cyber::physics::AssumptionLedgerRow;
using cyber::physics::AssumptionStatus;
using cyber::physics::InformationCriteria;
using cyber::proof::ProofClass;

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s\n", name);
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", name);
    }
}

bool starts_with(const std::string& value, const char* prefix) {
    return value.rfind(prefix, 0) == 0;
}

bool has_reason(const std::string& value, const char* needle) {
    return value.find(needle) != std::string::npos;
}

bool is_hex64(const std::string& value) {
    return value.size() == 64;
}

std::string hex64(char c) { return std::string(64, c); }

AssumptionLedgerRow base_row() {
    AssumptionLedgerRow row;
    row.field = "classical-mechanics";
    row.assumption_id = "linearity-of-force";
    row.statement = "the force law is linear in displacement";
    row.source_anchor = "textbook:newton-hooke";
    row.assumption_class = cyber::physics::AssumptionClass::Symmetry;
    row.delta = cyber::physics::make_one_bit_delta(3, 1);
    row.claim = "a cubic term changes the period with amplitude";
    row.refutes_if = "period is amplitude independent at order x^2";
    row.reopen_condition = "reopen if a controlled period measurement is made";
    row.producer_plane = "candidate-producer";
    return row;
}

AssumptionLedgerRow consistent_consistency_row() {
    AssumptionLedgerRow row = base_row();
    row.status = AssumptionStatus::ConsistentButUnproven;
    row.judge_plane = "independent-judge";
    row.consistency_checked = true;
    row.consistency_certificate_sha256 = hex64('b');
    row.evidence.push_back("dimension-check:sha");
    return row;
}

AssumptionLedgerRow consistent_fit_row() {
    AssumptionLedgerRow row = base_row();
    row.status = AssumptionStatus::ConsistentButUnproven;
    row.judge_plane = "independent-judge";
    row.fit.recorded = true;
    row.fit.control_recorded = true;
    row.fit.control = "null-model";
    row.fit.rmse = 0.5;
    row.fit.n = 10.0;
    row.fit.k = 2.0;
    row.fit.has_delta_aic = true;
    row.fit.delta_aic = -3.25;
    return row;
}

AssumptionLedgerRow proved_row() {
    AssumptionLedgerRow row = base_row();
    row.status = AssumptionStatus::ProvedRestricted;
    row.judge_plane = "independent-judge";
    row.proof_class = ProofClass::FiniteExhaustion;
    row.proof_domain = "n in [0,10]";
    row.proof_premises = "P1 recurrence holds for all n";
    row.certificate_sha256 = hex64('a');
    row.evidence.push_back("proof-certificate:fin-exhaustion");
    return row;
}

AssumptionLedgerRow refuted_row() {
    AssumptionLedgerRow row = base_row();
    row.status = AssumptionStatus::Refuted;
    row.judge_plane = "independent-judge";
    row.witness = "n=4,predicted=5,observed=6";
    return row;
}

} // namespace

int main() {
    /* Enums and deterministic one-bit delta validation. */
    check(std::string(cyber::physics::assumption_status_name(
                          AssumptionStatus::Quarantined)) == "quarantined",
          "quarantine status name is stable");
    check(cyber::physics::assumption_status_rank(
              AssumptionStatus::ProvedRestricted) >
              cyber::physics::assumption_status_rank(
                  AssumptionStatus::Quarantined),
          "status lattice orders proved above quarantined");
    cyber::physics::AssumptionStatus parsed = AssumptionStatus::Refuted;
    check(cyber::physics::assumption_status_from_name(
              "consistent-but-unproven", &parsed) &&
              parsed == AssumptionStatus::ConsistentButUnproven,
          "status parses from canonical name");
    check(!cyber::physics::assumption_status_transition_allowed(
              AssumptionStatus::Refuted, AssumptionStatus::Quarantined),
          "refuted status is terminal for direct transitions");

    using cyber::physics::validate_delta_vector;
    const auto good_delta = validate_delta_vector("010");
    check(good_delta.ok && good_delta.ones == 1 &&
              good_delta.bit_index == 1 && good_delta.bit_value,
          "one-bit delta accepts a single set bit");
    const auto zero_delta = validate_delta_vector("000");
    check(!zero_delta.ok &&
              has_reason(zero_delta.reason,
                         "CW_A25_MULTI_ASSUMPTION_LEAP") &&
              has_reason(zero_delta.reason, "l1=0"),
          "zero-bit delta rejected with typed RED");
    const auto two_delta = validate_delta_vector("110");
    check(!two_delta.ok &&
              has_reason(two_delta.reason,
                         "CW_A25_MULTI_ASSUMPTION_LEAP") &&
              has_reason(two_delta.reason, "l1=2"),
          "two-bit delta rejected with typed RED");
    const auto bad_delta = validate_delta_vector("0x0");
    check(!bad_delta.ok &&
              starts_with(bad_delta.reason, "RED:"),
          "non-binary delta rejected with typed RED");
    const auto empty_make =
        cyber::physics::make_one_bit_delta(0, 0);
    check(!validate_delta_vector(empty_make.vector).ok,
          "invalid one-bit delta construction is not admitted");
    const auto out_of_range =
        cyber::physics::make_one_bit_delta(3, 3);
    check(!validate_delta_vector(out_of_range.vector).ok,
          "out-of-range delta bit is not admitted");

    /* AIC/BIC deterministic values and finite guards. */
    const InformationCriteria ic =
        cyber::physics::compute_aic_bic(0.5, 10.0, 2.0);
    const double s2 = 0.25;
    const double expected_aic = 10.0 * std::log(s2) + 4.0;
    const double expected_bic = 10.0 * std::log(s2) + 2.0 * std::log(10.0);
    check(ic.ok && std::isfinite(ic.aic) && std::isfinite(ic.bic),
          "AIC/BIC finite for valid fit data");
    check(std::abs(ic.aic - expected_aic) <= 1e-12 &&
              std::abs(ic.bic - expected_bic) <= 1e-12,
          "AIC/BIC match exact deterministic formula");
    check(std::abs(expected_aic - (-9.862943611198906)) <= 1e-12 &&
              std::abs(expected_bic - (-9.257773425210815)) <= 1e-12,
          "AIC/BIC pinned numeric values are stable");
    const InformationCriteria ic_again =
        cyber::physics::compute_aic_bic(0.5, 10.0, 2.0);
    check(ic_again.ok && ic_again.aic == ic.aic &&
              ic_again.bic == ic.bic,
          "AIC/BIC deterministic on repeated call");

    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();
    const auto nan_rmse = cyber::physics::compute_aic_bic(nan, 10.0, 2.0);
    check(!nan_rmse.ok &&
              nan_rmse.reason == "NODATA:aic-nonfinite:rmse",
          "NaN RMSE is typed NODATA");
    const auto nan_n = cyber::physics::compute_aic_bic(0.5, nan, 2.0);
    check(!nan_n.ok && starts_with(nan_n.reason, "NODATA:aic-nonfinite:n"),
          "NaN n is typed NODATA");
    const auto inf_k = cyber::physics::compute_aic_bic(0.5, 10.0, inf);
    check(!inf_k.ok && starts_with(inf_k.reason, "NODATA:aic-nonfinite:k"),
          "infinite k is typed NODATA");
    const auto zero_n = cyber::physics::compute_aic_bic(0.5, 0.0, 2.0);
    check(!zero_n.ok && starts_with(zero_n.reason, "NODATA:aic-invalid:n"),
          "zero n is typed NODATA");
    const auto negative_k = cyber::physics::compute_aic_bic(0.5, 10.0, -1.0);
    check(!negative_k.ok &&
              starts_with(negative_k.reason, "NODATA:aic-invalid:k"),
          "negative k is typed NODATA");
    const auto zero_rmse = cyber::physics::compute_aic_bic(0.0, 10.0, 2.0);
    check(zero_rmse.ok && std::isfinite(zero_rmse.aic) &&
              std::isfinite(zero_rmse.bic),
          "zero RMSE clamps to finite deterministic criteria");

    /* Admission and default quarantine. */
    AssumptionLedger ledger;
    const AssumptionLedgerRow defaulted = base_row();
    check(defaulted.status == AssumptionStatus::Quarantined,
          "row default status is quarantine");
    const auto default_validation =
        cyber::physics::validate_assumption_row(defaulted);
    check(default_validation.ok,
          "complete default row is admissible in quarantine");
    const auto admitted = ledger.append(defaulted);
    check(admitted.ok && admitted.sequence == 1 &&
              is_hex64(admitted.candidate_id) &&
              is_hex64(admitted.receipt_sha256),
          "ledger admits a complete quarantined row");
    check(ledger.size() == 1 &&
              ledger.head_receipt_sha256() == admitted.receipt_sha256,
          "ledger head tracks admitted row");
    const auto found = ledger.find_by_receipt(admitted.receipt_sha256);
    check(found.has_value() &&
              found->assumption_id == "linearity-of-force" &&
              found->delta.bit_index == 1 &&
              found->delta.bit_value,
          "row schema preserves assumption id and one-bit delta");
    check(ledger.verify().ok, "fresh ledger chain verifies");

    AssumptionLedgerRow demote = base_row();
    demote.status = AssumptionStatus::ConsistentButUnproven;
    const AssumptionStatus demoted =
        cyber::physics::enforce_quarantine_default(demote);
    check(demoted == AssumptionStatus::Quarantined &&
              demote.status == AssumptionStatus::Quarantined,
          "quarantine default demotes unsupported status to quarantine");

    /* One-bit delta enforcement on admission. */
    AssumptionLedger delta_ledger;
    AssumptionLedgerRow two_bit = base_row();
    two_bit.delta.vector = "110";
    two_bit.delta.bit_index = 0;
    const auto two_bit_result = delta_ledger.append(two_bit);
    check(!two_bit_result.ok &&
              has_reason(two_bit_result.reason,
                         "CW_A25_MULTI_ASSUMPTION_LEAP") &&
              delta_ledger.size() == 0,
          "ledger rejects multi-assumption delta and mutates nothing");
    AssumptionLedgerRow bad_index = base_row();
    bad_index.delta.bit_index = 2;
    const auto bad_index_result = delta_ledger.append(bad_index);
    check(!bad_index_result.ok &&
              has_reason(bad_index_result.reason, "bit-index-mismatch"),
          "ledger rejects tampered bit-index metadata");
    AssumptionLedgerRow bad_value = base_row();
    bad_value.delta.bit_value = false;
    const auto bad_value_result = delta_ledger.append(bad_value);
    check(!bad_value_result.ok &&
              has_reason(bad_value_result.reason, "bit-value-not-set"),
          "ledger rejects false one-bit delta value");

    /* Missing evidence is typed NODATA/RED, never a bare pass. */
    AssumptionLedgerRow missing_consistency = consistent_consistency_row();
    missing_consistency.consistency_certificate_sha256.clear();
    const auto missing_consistency_result =
        cyber::physics::validate_assumption_row(missing_consistency);
    check(!missing_consistency_result.ok &&
              missing_consistency_result.reason ==
                  "NODATA:consistency-certificate-missing",
          "missing consistency certificate is typed NODATA");
    AssumptionLedgerRow bad_consistency = consistent_consistency_row();
    bad_consistency.consistency_certificate_sha256 = "not-a-sha";
    const auto bad_consistency_result =
        cyber::physics::validate_assumption_row(bad_consistency);
    check(!bad_consistency_result.ok &&
              has_reason(bad_consistency_result.reason,
                         "CW_A25_INCONSISTENT_ADMISSION"),
          "malformed consistency certificate is typed RED");

    AssumptionLedgerRow nan_fit = consistent_fit_row();
    nan_fit.fit.rmse = nan;
    const auto nan_fit_result =
        cyber::physics::validate_assumption_row(nan_fit);
    check(!nan_fit_result.ok &&
              nan_fit_result.reason == "NODATA:aic-nonfinite:rmse",
          "fit row with NaN RMSE is typed NODATA");
    AssumptionLedgerRow no_control = consistent_fit_row();
    no_control.fit.control_recorded = false;
    const auto no_control_result =
        cyber::physics::validate_assumption_row(no_control);
    check(!no_control_result.ok &&
              has_reason(no_control_result.reason,
                         "CW_A25_UNCONTROLLED_FIT") &&
              has_reason(no_control_result.reason, "control-missing"),
          "fit without recorded control is rejected");
    AssumptionLedgerRow no_penalty = consistent_fit_row();
    no_penalty.fit.has_delta_aic = false;
    const auto no_penalty_result =
        cyber::physics::validate_assumption_row(no_penalty);
    check(!no_penalty_result.ok &&
              has_reason(no_penalty_result.reason, "penalty-missing"),
          "fit without penalty is rejected");
    AssumptionLedgerRow nan_penalty = consistent_fit_row();
    nan_penalty.fit.delta_aic = nan;
    const auto nan_penalty_result =
        cyber::physics::validate_assumption_row(nan_penalty);
    check(!nan_penalty_result.ok &&
              nan_penalty_result.reason == "NODATA:aic-nonfinite:delta-aic",
          "non-finite delta-AIC is typed NODATA");
    AssumptionLedgerRow bad_aic = consistent_fit_row();
    bad_aic.fit.aic = 123.456;
    const auto bad_aic_result = ledger.append(bad_aic);
    check(!bad_aic_result.ok &&
              has_reason(bad_aic_result.reason, "aic-mismatch"),
          "tampered stored AIC is rejected");
    AssumptionLedgerRow witnessless = refuted_row();
    witnessless.witness.clear();
    const auto witnessless_result =
        cyber::physics::validate_assumption_row(witnessless);
    check(!witnessless_result.ok &&
              witnessless_result.reason == "NODATA:witness-missing",
          "refutation without witness is typed NODATA");

    AssumptionLedger exposure_ledger;
    AssumptionLedgerRow bad_proof = proved_row();
    bad_proof.certificate_sha256.clear();
    const auto bad_proof_result = exposure_ledger.append(bad_proof);
    check(!bad_proof_result.ok &&
              has_reason(bad_proof_result.reason,
                         "CW_A25_UNBOUNDED_PROOF_CLAIM") &&
              has_reason(bad_proof_result.reason, "certificate-missing"),
          "proved-restricted claim without certificate rejected");
    AssumptionLedgerRow nodata_proof = proved_row();
    nodata_proof.proof_class = ProofClass::NoData;
    const auto nodata_proof_result =
        cyber::physics::validate_assumption_row(nodata_proof);
    check(!nodata_proof_result.ok &&
              has_reason(nodata_proof_result.reason, "proof-class-nodata"),
          "NoData proof class cannot support proved-restricted");
    AssumptionLedgerRow self_judge = consistent_consistency_row();
    self_judge.judge_plane = self_judge.producer_plane;
    const auto self_judge_result =
        cyber::physics::validate_assumption_row(self_judge);
    check(!self_judge_result.ok &&
              has_reason(self_judge_result.reason,
                         "CW_D25_SELF_JUDGE"),
          "self-judging row is rejected");
    AssumptionLedgerRow leak = base_row();
    leak.witness = "n=1,predicted=0,observed=1";
    const auto leak_result = cyber::physics::validate_assumption_row(leak);
    check(!leak_result.ok &&
              has_reason(leak_result.reason, "CW_A25_QUARANTINE_LEAK"),
          "witness on quarantined row is a quarantine leak");

    /* Positive evidence admissions: consistency, controlled fit, proof. */
    AssumptionLedger evidence_ledger;
    const auto consistency_admit =
        evidence_ledger.append(consistent_consistency_row());
    check(consistency_admit.ok, "consistency certificate admits consistent row");
    AssumptionLedgerRow fit_admit = evidence_ledger.append(consistent_fit_row()).ok
                                        ? evidence_ledger.rows().back()
                                        : AssumptionLedgerRow{};
    check(fit_admit.sequence == 2 &&
              fit_admit.status == AssumptionStatus::ConsistentButUnproven &&
              std::isfinite(fit_admit.fit.aic) &&
              std::abs(fit_admit.fit.aic - ic.aic) <= 1e-12 &&
              std::abs(fit_admit.fit.bic - ic.bic) <= 1e-12,
          "controlled fit fills deterministic AIC/BIC into row");
    const auto proof_admit = evidence_ledger.append(proved_row());
    check(proof_admit.ok && evidence_ledger.rows().back().status ==
                                AssumptionStatus::ProvedRestricted &&
              evidence_ledger.rows().back().proof_class ==
                  ProofClass::FiniteExhaustion,
          "restricted proof certificate admits proved-restricted row");

    /* Tamper, duplicate and terminal status-transition rejection. */
    AssumptionLedger tamper_ledger = ledger;
    auto tampered_rows = tamper_ledger.rows();
    tampered_rows[0].statement = "tampered statement";
    const auto tamper_verify =
        cyber::physics::verify_assumption_chain(tampered_rows);
    check(!tamper_verify.ok &&
              has_reason(tamper_verify.reason, "candidate-id-mismatch"),
          "chain verification rejects tampered row content");
    auto receipt_tampered = ledger.rows();
    receipt_tampered[0].receipt_sha256[0] =
        receipt_tampered[0].receipt_sha256[0] == '0' ? '1' : '0';
    check(!cyber::physics::verify_assumption_chain(receipt_tampered).ok,
          "chain verification rejects tampered receipt");
    AssumptionLedgerRow forged_id = base_row();
    forged_id.candidate_id = hex64('c');
    const auto forged_result = ledger.append(forged_id);
    check(!forged_result.ok &&
              has_reason(forged_result.reason, "candidate-id-mismatch"),
          "ledger rejects forged candidate id");
    const auto duplicate_result = ledger.append(base_row());
    check(!duplicate_result.ok &&
              has_reason(duplicate_result.reason, "duplicate-candidate"),
          "ledger rejects duplicate candidate row");

    AssumptionLedger transition_ledger;
    const auto refuted_admit = transition_ledger.append(refuted_row());
    check(refuted_admit.ok, "refuted row with witness is admitted");
    const auto retired_refuted = transition_ledger.retire(
        refuted_admit.receipt_sha256, "terminal witness");
    check(!retired_refuted.ok &&
              has_reason(retired_refuted.reason, "terminal"),
          "retiring refuted candidate is rejected as terminal");
    AssumptionLedgerRow after_refuted = proved_row();
    after_refuted.prev_row = refuted_admit.receipt_sha256;
    const auto after_refuted_result =
        transition_ledger.append(after_refuted);
    check(!after_refuted_result.ok &&
              has_reason(after_refuted_result.reason,
                         "status-transition-terminal") &&
              transition_ledger.size() == 1,
          "direct status transition from refuted is rejected");

    /* Retirement and reopen with an explicit condition. */
    AssumptionLedger lifecycle;
    const auto lifecycle_row = lifecycle.append(base_row());
    check(lifecycle_row.ok, "lifecycle row admitted in quarantine");
    const auto retire_empty =
        lifecycle.retire(lifecycle_row.receipt_sha256, "");
    check(!retire_empty.ok &&
              starts_with(retire_empty.reason, "RED:"),
          "retirement without reason is rejected");
    const auto retired =
        lifecycle.retire(lifecycle_row.receipt_sha256,
                         "superseded by controlled measurement");
    check(retired.ok && lifecycle.size() == 2 &&
              lifecycle.rows().back().retired &&
              lifecycle.rows().back().status ==
                  AssumptionStatus::Quarantined &&
              lifecycle.rows().back().prev_row ==
                  lifecycle_row.receipt_sha256,
          "retirement appends quarantined linked row");
    const auto reopen_empty =
        lifecycle.reopen(retired.receipt_sha256, "");
    check(!reopen_empty.ok &&
              has_reason(reopen_empty.reason, "reopen-condition-missing"),
          "reopen without condition is rejected");
    const auto reopened =
        lifecycle.reopen(retired.receipt_sha256,
                         "new amplitude sweep data available");
    check(reopened.ok && lifecycle.size() == 3 &&
              lifecycle.rows().back().reopened &&
              !lifecycle.rows().back().retired &&
              lifecycle.rows().back().status ==
                  AssumptionStatus::Quarantined &&
              lifecycle.rows().back().reopen_condition ==
                  "new amplitude sweep data available" &&
              lifecycle.rows().back().prev_row ==
                  retired.receipt_sha256,
          "reopen appends fresh quarantined row with condition");
    check(lifecycle.verify().ok, "retire/reopen chain verifies");

    const auto refuted_reopen =
        transition_ledger.reopen(refuted_admit.receipt_sha256,
                                 "new independent counterexample test");
    check(refuted_reopen.ok &&
              transition_ledger.rows().back().reopened &&
              transition_ledger.rows().back().status ==
                  AssumptionStatus::Quarantined &&
              transition_ledger.rows().back().prev_row ==
                  refuted_admit.receipt_sha256 &&
              transition_ledger.verify().ok,
          "reopen from refuted appends new quarantined row with condition");

    /* Deterministic JSON and chained receipt SHA. */
    AssumptionLedger deterministic_a;
    AssumptionLedger deterministic_b;
    const auto a1 = deterministic_a.append(consistent_fit_row());
    const auto b1 = deterministic_b.append(consistent_fit_row());
    const auto a2 = deterministic_a.append(proved_row());
    const auto b2 = deterministic_b.append(proved_row());
    check(a1.ok && b1.ok && a2.ok && b2.ok &&
              a1.receipt_sha256 == b1.receipt_sha256 &&
              a2.receipt_sha256 == b2.receipt_sha256 &&
              deterministic_a.head_receipt_sha256() ==
                  deterministic_b.head_receipt_sha256(),
          "identical ledgers produce identical chained receipts");
    const std::string json_a =
        cyber::physics::assumption_row_json(deterministic_a.rows().back());
    const std::string json_b =
        cyber::physics::assumption_row_json(deterministic_b.rows().back());
    check(json_a == json_b &&
              json_a.find("\"assumption_id\":\"linearity-of-force\"") !=
                  std::string::npos &&
              json_a.find("\"delta\":{\"vector\":\"010\"") !=
                  std::string::npos &&
              json_a.find("\"proof_class\":\"FiniteExhaustion\"") !=
                  std::string::npos &&
              json_a.find("\"aic\":") != std::string::npos &&
              json_a.find("\"status\":\"proved-restricted\"") !=
                  std::string::npos,
          "canonical JSON is deterministic and carries schema fields");
    check(is_hex64(cyber::physics::assumption_row_candidate_id(
              deterministic_a.rows().back())) &&
              is_hex64(cyber::physics::assumption_row_receipt_sha256(
                  deterministic_a.rows().back())),
          "row candidate id and receipt SHA are hex-64");
    check(deterministic_a.verify().ok && deterministic_b.verify().ok,
          "deterministic ledgers verify");

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
