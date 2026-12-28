// Plan 25 §11 assumption-ledger production wiring tests.
//
// These tests exercise the promotion gate that connects the discovery loop
// (run_discovery_cycle / admit_judged) to the assumption ledger's one-bit
// delta and quarantine lattice.  They are two-sided: every gate that can
// refuse a candidate is also shown to accept it when the candidate is valid,
// and the in-process cut-wire is shown to reproduce the pre-ledger archive
// decision.
//
// Build in a private build directory:
//   make BUILD_DIR=/tmp/opencode/w13_plan25 -j4
//       /tmp/opencode/w13_plan25/test_plan25_ledger_wiring
//   /tmp/opencode/w13_plan25/test_plan25_ledger_wiring

#include "cyber/discovery.hpp"

#include "scratch_root.hpp"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

namespace {

using cyber::discovery::ArchiveCell;
using cyber::discovery::AssumptionAdmission;
using cyber::discovery::AssumptionAdmissionInput;
using cyber::discovery::AssumptionGate;
using cyber::discovery::AssumptionLedger;
using cyber::discovery::AssumptionStatus;
using cyber::discovery::DiscoveryArchive;
using cyber::discovery::DiscoveryCycleInput;
using cyber::discovery::DiscoveryCycleResult;
using cyber::discovery::DiscoveryReceipt;
using cyber::discovery::Verdict;
using cyber::discovery::admit_discovery_receipt;
using cyber::discovery::admit_judged;
using cyber::discovery::assumption_ledger_enabled;
using cyber::discovery::load_assumption_ledger_jsonl;
using cyber::discovery::persist_assumption_ledger_jsonl;
using cyber::discovery::run_discovery_cycle;
using cyber::discovery::verify_ledger_chain;

int g_failed = 0;
std::size_t g_checks = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d - %s\n", __func__, __LINE__,        \
                         (msg));                                                  \
            ++g_failed;                                                           \
        }                                                                         \
    } while (0)

bool is_hex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool has_reason(const std::string& value, const char* needle) {
    return value.find(needle) != std::string::npos;
}

std::string hex64(char c) { return std::string(64, c); }

AssumptionAdmissionInput math_input() {
    AssumptionAdmissionInput in;
    in.field = "mathematics";
    in.baseline_assumption = "the law grammar is adequate";
    in.source_anchor = "plan25:2:law-grammar";
    in.assumption_width = 3;
    in.changed_index = 0;
    in.refutes_if = "a held-out counterexample";
    in.reopen_condition = "reopen if the grammar changes";
    return in;
}

DiscoveryReceipt base_receipt(Verdict verdict) {
    DiscoveryReceipt r;
    r.domain = "mathematics";
    r.claim = "a(n) is periodic mod 3 with period 2";
    r.verdict = verdict;
    r.producer_plane = "test/producer";
    r.judge_plane = "test/judge";
    r.checks = 8;
    r.held_out = 4;
    r.receipt_sha256 = hex64('e');
    return r;
}

DiscoveryReceipt proven_receipt() {
    DiscoveryReceipt r = base_receipt(Verdict::Proven);
    r.certificate =
        "periodic-residue;m=3;p=2;mu=0;lambda=2;premise=a(n)=2*a(n-1)";
    r.certificate_sha256 = hex64('c');
    return r;
}

DiscoveryReceipt evidenced_receipt() {
    return base_receipt(Verdict::Evidenced);
}

DiscoveryReceipt refuted_receipt(bool witness) {
    DiscoveryReceipt r = base_receipt(Verdict::Refuted);
    r.claim = "a(n) is linear";
    if (witness) r.witness = "n=4 predicted 5 observed 6";
    return r;
}

/* ------------------------------------------------------------------ */

void test_valid_proven_receipt_is_promoted() {
    AssumptionLedger ledger;
    const AssumptionAdmission a =
        admit_discovery_receipt(ledger, proven_receipt(), math_input());
    CHECK(a.admitted, "a valid proven receipt is ledgered");
    CHECK(a.promotion_allowed, "the lattice promotes a certified proof");
    CHECK(a.claimed_status == AssumptionStatus::ProvedRestricted &&
              a.enforced_status == AssumptionStatus::ProvedRestricted,
          "claimed and enforced status agree for a certified proof");
    CHECK(is_hex64(a.candidate_id) && is_hex64(a.receipt_sha256),
          "the ledger row has hex-64 addresses");
    CHECK(ledger.size() == 1 && verify_ledger_chain(ledger.rows()).ok,
          "the admitted row verifies as a chain");
}

void test_uncertified_proof_is_quarantined_and_blocked() {
    AssumptionLedger ledger;
    DiscoveryReceipt r = proven_receipt();
    r.certificate.clear();
    r.certificate_sha256.clear();
    const AssumptionAdmission a = admit_discovery_receipt(ledger, r, math_input());
    CHECK(a.admitted, "the row is still recorded for audit");
    CHECK(!a.promotion_allowed, "an uncertified proof is never promoted");
    CHECK(a.claimed_status == AssumptionStatus::ProvedRestricted &&
              a.enforced_status == AssumptionStatus::Quarantined,
          "the quarantine default demotes the claim");
    CHECK(has_reason(a.reason, "CW_A25_QUARANTINE_LEAK") &&
              has_reason(a.reason, "promotion-below-lattice"),
          "the refusal is a typed RED token");
}

void test_unknown_proof_class_is_quarantined() {
    AssumptionLedger ledger;
    DiscoveryReceipt r = proven_receipt();
    r.certificate = "mystery-proof;step=1";
    const AssumptionAdmission a = admit_discovery_receipt(ledger, r, math_input());
    CHECK(a.admitted && !a.promotion_allowed,
          "a proof outside ProofClass cannot be promoted");
    CHECK(a.enforced_status == AssumptionStatus::Quarantined,
          "an unknown class stays quarantined");
}

void test_multi_bit_delta_is_rejected() {
    AssumptionLedger ledger;
    AssumptionAdmissionInput in = math_input();
    in.delta_vector = "101";
    const AssumptionAdmission a =
        admit_discovery_receipt(ledger, proven_receipt(), in);
    CHECK(!a.admitted && !a.promotion_allowed,
          "a two-bit generation step is refused");
    CHECK(has_reason(a.reason, "CW_A25_MULTI_ASSUMPTION_LEAP"),
          "the refusal names the multi-assumption cut-wire");
    CHECK(ledger.size() == 0, "a rejected row never mutates the ledger");
}

void test_self_judged_receipt_is_rejected() {
    AssumptionLedger ledger;
    DiscoveryReceipt r = proven_receipt();
    r.judge_plane = r.producer_plane;
    const AssumptionAdmission a =
        admit_discovery_receipt(ledger, r, math_input());
    CHECK(!a.admitted && !a.promotion_allowed, "a self-judged row is refused");
    CHECK(has_reason(a.reason, "CW_D25_SELF_JUDGE"),
          "the refusal names the self-judge cut-wire");
}

void test_refuted_requires_a_witness() {
    AssumptionLedger without;
    const AssumptionAdmission a =
        admit_discovery_receipt(without, refuted_receipt(false), math_input());
    CHECK(a.admitted && !a.promotion_allowed,
          "a witnessless refutation is never promoted");
    CHECK(a.enforced_status == AssumptionStatus::Quarantined,
          "a witnessless refutation is quarantined");

    AssumptionLedger with;
    const AssumptionAdmission b =
        admit_discovery_receipt(with, refuted_receipt(true), math_input());
    CHECK(b.admitted && b.promotion_allowed &&
              b.enforced_status == AssumptionStatus::Refuted,
          "a witnessed refutation is admitted as terminal");
}

void test_evidenced_requires_consistency_evidence() {
    AssumptionLedger held;
    const AssumptionAdmission a =
        admit_discovery_receipt(held, evidenced_receipt(), math_input());
    CHECK(a.admitted && a.promotion_allowed &&
              a.enforced_status == AssumptionStatus::ConsistentButUnproven,
          "held-out consistency supports consistent-but-unproven");

    AssumptionLedger unseen;
    DiscoveryReceipt r = evidenced_receipt();
    r.held_out = 0;
    const AssumptionAdmission b =
        admit_discovery_receipt(unseen, r, math_input());
    CHECK(b.admitted && !b.promotion_allowed &&
              b.enforced_status == AssumptionStatus::Quarantined,
          "evidence with no held-out observation is quarantined");
}

void test_terminal_transition_is_rejected() {
    AssumptionLedger ledger;
    const AssumptionAdmission terminal =
        admit_discovery_receipt(ledger, refuted_receipt(true), math_input());
    CHECK(terminal.admitted && terminal.enforced_status == AssumptionStatus::Refuted,
          "the terminal row is admitted first");

    AssumptionAdmissionInput update = math_input();
    update.prev_row = terminal.receipt_sha256;
    DiscoveryReceipt r = proven_receipt();
    r.claim = "a different law";
    const AssumptionAdmission a =
        admit_discovery_receipt(ledger, r, update);
    CHECK(!a.admitted && !a.promotion_allowed,
          "a transition out of refuted is refused");
    CHECK(has_reason(a.reason, "status-transition-terminal"),
          "the refusal is the typed terminal-transition reason");
    CHECK(ledger.size() == 1, "the refused transition appends nothing");
}

void test_archive_promotion_gate_is_two_sided() {
    ArchiveCell cell;
    cell.descriptor = "math/lattice";
    cell.claim = "candidate";
    cell.fitness = 1.0;
    cell.verdict = Verdict::Proven;

    const auto make_receipt = [] {
        DiscoveryReceipt r;
        r.domain = "test";
        r.claim = "candidate";
        r.verdict = Verdict::Proven;
        r.producer_plane = "test/proposer";
        r.judge_plane = "test/judge";
        r.checks = 1;
        r.held_out = 1;
        /* Records a step (fabrication-clean) but names no known proof class,
         * so only the assumption lattice can refuse it. */
        r.certificate = "unknown-class;step=1";
        return r;
    };

    AssumptionAdmissionInput in;
    in.field = "test";
    in.baseline_assumption = "the proof class is known";
    in.source_anchor = "test:anchor";
    in.assumption_width = 2;
    in.changed_index = 0;

    {
        DiscoveryArchive archive;
        AssumptionLedger ledger;
        DiscoveryReceipt r = make_receipt();
        AssumptionGate gate;
        gate.ledger = &ledger;
        gate.input = in;
        gate.enforce = true;
        AssumptionAdmission admission;
        gate.admission = &admission;
        const bool retained = admit_judged(archive, cell, r, {}, &gate);
        CHECK(!retained, "the gate withholds an unclassified proof");
        CHECK(admission.admitted && !admission.promotion_allowed,
              "the row is quarantined, not promoted");
        CHECK(!archive.best(cell.descriptor).has_value(),
              "nothing reached the archive");
        CHECK(verify_ledger_chain(ledger.rows()).ok,
              "the quarantined row is chained");
    }

    {
        /* Cut-wire: the same candidate under enforce=false must reproduce the
         * pre-ledger archive decision, while still recording the lattice. */
        DiscoveryArchive archive;
        AssumptionLedger ledger;
        DiscoveryReceipt r = make_receipt();
        AssumptionGate gate;
        gate.ledger = &ledger;
        gate.input = in;
        gate.enforce = false;
        AssumptionAdmission admission;
        gate.admission = &admission;
        const bool retained = admit_judged(archive, cell, r, {}, &gate);
        CHECK(retained, "the cut-wire restores the old accept");
        CHECK(!admission.promotion_allowed,
              "the lattice answer is recorded under the cut-wire too");
        CHECK(archive.best(cell.descriptor).has_value(),
              "the cell is archived only under the cut-wire");
    }
}

void test_production_cycle_runs_the_ledger() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    in.algorithm = cyber::discovery::SynthesisSpec{};
    in.algorithm->name = "max(x,y)";
    in.algorithm->examples = {{3, 5, 5}, {-2, 7, 7}, {9, 1, 9}};
    in.algorithm->domain_lo = -8;
    in.algorithm->domain_hi = 8;
    in.algorithm->max_nodes = 5;

    AssumptionLedger ledger;
    const DiscoveryCycleResult res = run_discovery_cycle(in, &ledger);
    CHECK(!res.assumption_ledger_root_sha256.empty() &&
              is_hex64(res.assumption_ledger_root_sha256),
          "the cycle publishes a hex-64 ledger root");
    CHECK(res.assumption_ledger_root_sha256 == ledger.head_receipt_sha256(),
          "the published root is the ledger head");
    CHECK(res.assumption_admitted == ledger.size(),
          "one admission per ledger row");
    CHECK(res.assumption_admitted >= res.receipts.size(),
          "every top-level receipt is ledgered");
    CHECK(res.assumption_blocked == 0 &&
              res.assumption_block_reasons.empty(),
          "no valid production candidate is blocked");
    CHECK(verify_ledger_chain(ledger.rows()).ok,
          "the production ledger verifies as a chain");

    for (const auto& r : res.receipts) {
        const std::string evidence = "discovery_receipt:" + r.receipt_sha256;
        const cyber::discovery::AssumptionRow* row = nullptr;
        for (const auto& candidate : ledger.rows()) {
            for (const auto& ref : candidate.evidence) {
                if (ref == evidence) row = &candidate;
            }
        }
        CHECK(row != nullptr, "every receipt has a ledger row");
        if (row == nullptr) continue;
        if (r.verdict == Verdict::Proven) {
            CHECK(row->status == AssumptionStatus::ProvedRestricted,
                  "a proven receipt is proved-restricted");
        } else if (r.verdict == Verdict::Refuted) {
            CHECK(row->status == AssumptionStatus::Refuted,
                  "a refuted receipt stays refuted");
        } else if (r.verdict == Verdict::Evidenced) {
            CHECK(row->status == AssumptionStatus::ConsistentButUnproven,
                  "an evidenced receipt is consistent-but-unproven");
        }
    }
}

void test_cycle_is_deterministic() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    AssumptionLedger a;
    AssumptionLedger b;
    const DiscoveryCycleResult ra = run_discovery_cycle(in, &a);
    const DiscoveryCycleResult rb = run_discovery_cycle(in, &b);
    CHECK(ra.assumption_ledger_root_sha256 == rb.assumption_ledger_root_sha256,
          "identical cycles produce identical ledger roots");
    CHECK(a.rows().size() == b.rows().size(),
          "identical cycles produce identical row counts");
}

void test_cycle_cut_wire_keeps_the_archive() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    AssumptionLedger gated;
    const DiscoveryCycleResult on = run_discovery_cycle(in, &gated);
    in.enforce_assumption_ledger = false;
    AssumptionLedger cut;
    const DiscoveryCycleResult off = run_discovery_cycle(in, &cut);
    CHECK(on.archive.occupied() == off.archive.occupied(),
          "the cut-wire reproduces the pre-ledger archive");
    CHECK(on.receipts.size() == off.receipts.size(),
          "the cut-wire reproduces the receipt set");
    CHECK(!cut.rows().empty(),
          "the ledger is still recorded under the cut-wire");
}

void test_environment_cut_wire() {
    ::unsetenv("CYBER_ASSUMPTION_LEDGER");
    CHECK(assumption_ledger_enabled(), "the gate is on by default");
    ::setenv("CYBER_ASSUMPTION_LEDGER", "0", 1);
    CHECK(!assumption_ledger_enabled(), "=0 disables the gate");
    ::setenv("CYBER_ASSUMPTION_LEDGER", "false", 1);
    CHECK(!assumption_ledger_enabled(), "=false disables the gate");
    ::setenv("CYBER_ASSUMPTION_LEDGER", "1", 1);
    CHECK(assumption_ledger_enabled(), "=1 keeps the gate on");
    ::unsetenv("CYBER_ASSUMPTION_LEDGER");
}

void test_ledger_persistence_roundtrip() {
    test_support::ScratchRoot scratch;
    const std::string path =
        (scratch.path() / "plan25_ledger_wiring.jsonl").string();
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    AssumptionLedger ledger;
    const DiscoveryCycleResult res = run_discovery_cycle(in, &ledger);
    const auto persisted = persist_assumption_ledger_jsonl(ledger, path);
    CHECK(persisted.ok && persisted.written == ledger.size(),
          "the cycle ledger persists to JSONL");
    const auto loaded = load_assumption_ledger_jsonl(path);
    CHECK(loaded.ok && loaded.rows == ledger.size(),
          "the persisted ledger reloads");
    CHECK(loaded.ledger.head_receipt_sha256() ==
              res.assumption_ledger_root_sha256,
          "the reloaded head equals the published root");
    CHECK(verify_ledger_chain(loaded.ledger.rows()).ok,
          "the reloaded chain verifies");
}

void test_tampered_row_is_detected() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    AssumptionLedger ledger;
    run_discovery_cycle(in, &ledger);
    CHECK(verify_ledger_chain(ledger.rows()).ok, "the pristine chain verifies");
    auto rows = ledger.rows();
    CHECK(!rows.empty(), "there is a row to tamper with");
    if (!rows.empty()) {
        rows[0].claim = "tampered claim";
        CHECK(!verify_ledger_chain(rows).ok,
              "a tampered row breaks the chain");
    }
}

void test_delta_mutation_breaks_the_chain() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    AssumptionLedger ledger;
    run_discovery_cycle(in, &ledger);
    auto rows = ledger.rows();
    CHECK(!rows.empty(), "there is a delta to mutate");
    if (rows.empty()) return;
    const std::string original = rows[0].delta_vector;
    const std::size_t one = original.find('1');
    CHECK(one != std::string::npos, "the admitted row has one set bit");
    rows[0].delta_vector[one] = '0';
    CHECK(!verify_ledger_chain(rows).ok,
          "flipping the one bit breaks the candidate-id chain");
    rows[0].delta_vector = original;
    CHECK(verify_ledger_chain(rows).ok, "restoring the bit restores the chain");
}

void test_environment_cut_wire_in_the_cycle() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    AssumptionLedger gated;
    const DiscoveryCycleResult on = run_discovery_cycle(in, &gated);
    ::setenv("CYBER_ASSUMPTION_LEDGER", "0", 1);
    AssumptionLedger cut;
    const DiscoveryCycleResult off = run_discovery_cycle(in, &cut);
    ::unsetenv("CYBER_ASSUMPTION_LEDGER");
    CHECK(on.archive.occupied() == off.archive.occupied(),
          "CYBER_ASSUMPTION_LEDGER=0 reproduces the pre-ledger archive");
    CHECK(!cut.rows().empty(),
          "the environment cut-wire still records the ledger");
    CHECK(off.assumption_ledger_root_sha256 == cut.head_receipt_sha256(),
          "the cut-wire run still publishes its ledger root");
}

void test_gate_rejection_blocks_the_archive() {
    ArchiveCell cell;
    cell.descriptor = "math/gate-reject";
    cell.claim = "candidate";
    cell.fitness = 1.0;
    cell.verdict = Verdict::Proven;

    DiscoveryReceipt r;
    r.domain = "test";
    r.claim = "candidate";
    r.verdict = Verdict::Proven;
    r.producer_plane = "test/proposer";
    r.judge_plane = "test/judge";
    r.checks = 1;
    r.held_out = 1;
    r.certificate = "unknown-class;step=1";

    AssumptionAdmissionInput in;
    in.field = "test";
    in.baseline_assumption = "the proof class is known";
    in.source_anchor = "test:anchor";
    in.assumption_width = 2;
    in.changed_index = 0;
    in.delta_vector = "11"; /* mutation seam: two assumptions */

    DiscoveryArchive archive;
    AssumptionLedger ledger;
    AssumptionGate gate;
    gate.ledger = &ledger;
    gate.input = in;
    gate.enforce = true;
    AssumptionAdmission admission;
    gate.admission = &admission;
    const bool retained = admit_judged(archive, cell, r, {}, &gate);
    CHECK(!retained, "a multi-bit generation step never reaches the archive");
    CHECK(!admission.admitted && !admission.promotion_allowed,
          "the ledger refuses the multi-bit row");
    CHECK(has_reason(admission.reason, "CW_A25_MULTI_ASSUMPTION_LEAP"),
          "the refusal is the typed multi-assumption RED");
    CHECK(ledger.size() == 0, "the refused candidate appends no row");
    CHECK(!archive.best(cell.descriptor).has_value(),
          "the archive stays empty on refusal");
}

} // namespace

int main() {
    test_valid_proven_receipt_is_promoted();
    test_uncertified_proof_is_quarantined_and_blocked();
    test_unknown_proof_class_is_quarantined();
    test_multi_bit_delta_is_rejected();
    test_self_judged_receipt_is_rejected();
    test_refuted_requires_a_witness();
    test_evidenced_requires_consistency_evidence();
    test_terminal_transition_is_rejected();
    test_archive_promotion_gate_is_two_sided();
    test_production_cycle_runs_the_ledger();
    test_cycle_is_deterministic();
    test_cycle_cut_wire_keeps_the_archive();
    test_environment_cut_wire();
    test_ledger_persistence_roundtrip();
    test_tampered_row_is_detected();
    test_delta_mutation_breaks_the_chain();
    test_environment_cut_wire_in_the_cycle();
    test_gate_rejection_blocks_the_archive();

    std::printf("\n%zu checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
