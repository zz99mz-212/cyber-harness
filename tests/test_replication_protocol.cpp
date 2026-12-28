/*
 * Tests for cyber/replication_protocol.hpp (Plan 15 multi-team replication).
 */

#include "cyber/core.hpp"
#include "cyber/replication_protocol.hpp"

#include <cmath>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failed = 0;
int g_checks = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "     \
                      << (msg) << "\n";                                        \
            ++g_failed;                                                        \
        }                                                                      \
    } while (0)

std::string sha(std::string_view s) {
    return cyber::core::sha256_hex(s);
}

cyber::metrology::ReplicationTeamResult team(std::string id,
                                             std::string host,
                                             std::string prereg,
                                             bool reproduced = true) {
    using namespace cyber::metrology;
    ReplicationTeamResult t;
    t.team_id = id;
    t.producer_plane = "plane-" + id;
    t.judge_plane = "judge-" + id;
    t.host_id = host;
    t.preregistration_sha256 = prereg;
    t.receipt_ref = "receipts/" + id + ".json";
    t.receipt_sha256 = sha("receipt:" + id + ":" + host);
    t.reproduced = reproduced;
    return t;
}

cyber::metrology::ReplicationProtocol base_protocol() {
    using namespace cyber::metrology;
    ReplicationProtocol p;
    p.prereg.experiment_id = "EXP-01";
    p.prereg.hypothesis = "DAG control beats ReAct at equal budget";
    p.prereg.primary_endpoint = "verified_task_success";
    p.prereg.script_sha256 = sha("analysis-script");
    p.prereg.preregistration_sha256 = sha("prereg-v1");
    p.primary_team_id = "team-a";
    p.teams.push_back(team("team-a", "host-1",
                           p.prereg.preregistration_sha256, true));
    p.teams.push_back(team("team-b", "host-2",
                           p.prereg.preregistration_sha256, true));
    return p;
}

void test_missing_prereg() {
    using namespace cyber::metrology;
    auto p = base_protocol();
    p.prereg.preregistration_sha256.clear();
    auto ev = evaluate_replication_protocol(p);
    CHECK(ev.status == "RED:NO_PREREG", "missing prereg rejected");
    CHECK(ev.rejected && !ev.replicated, "missing prereg flags");
    CHECK(ev.manifest_sha256.size() == 64, "evaluation sealed");

    auto p2 = base_protocol();
    p2.prereg.preregistration_sha256 = "not-a-sha";
    auto ev2 = evaluate_replication_protocol(p2);
    CHECK(ev2.status == "RED:prereg-sha-invalid",
          "malformed prereg SHA rejected");

    auto p3 = base_protocol();
    p3.teams[1].preregistration_sha256.clear();
    auto ev3 = evaluate_replication_protocol(p3);
    CHECK(ev3.status == "RED:NO_PREREG",
          "team missing prereg SHA rejected");

    auto p4 = base_protocol();
    p4.teams[1].preregistration_sha256 = sha("other-prereg");
    auto ev4 = evaluate_replication_protocol(p4);
    CHECK(ev4.status == "RED:prereg-sha-mismatch",
          "team prereg mismatch rejected");
}

void test_single_team_not_replicated() {
    using namespace cyber::metrology;
    auto p = base_protocol();
    p.teams.resize(1);
    auto ev = evaluate_replication_protocol(p);
    CHECK(ev.status == "NODATA:not-replicated",
          "single team is NODATA:not-replicated");
    CHECK(!ev.replicated && !ev.rejected, "single team flags");
    CHECK(ev.independent_teams == 1, "single independent team counted");
    CHECK(ev.reproduced_teams == 1, "single reproduced team counted");

    auto empty = base_protocol();
    empty.teams.clear();
    auto ev_empty = evaluate_replication_protocol(empty);
    CHECK(ev_empty.status == "NODATA:not-replicated",
          "no teams is NODATA:not-replicated");
    CHECK(ev_empty.reason == "no-teams", "no-teams reason");
}

void test_two_independent_teams_replicated() {
    using namespace cyber::metrology;
    const auto p = base_protocol();
    auto ev = evaluate_replication_protocol(p);
    CHECK(ev.status == "REPLICATED", "two independent teams replicate");
    CHECK(ev.replicated && !ev.rejected && !ev.disagreement,
          "replicated flags");
    CHECK(ev.independent_teams == 2, "two independent teams");
    CHECK(ev.independent_hosts == 2, "two independent hosts");
    CHECK(ev.reproduced_teams == 2, "two reproduced teams");
    CHECK(ev.reason == "two-or-more-independent-teams-reproduced",
          "replicated reason");
    CHECK(ev.manifest_sha256.size() == 64, "evaluation has manifest SHA");
}

void test_self_replication_rejected() {
    using namespace cyber::metrology;
    /* Same team id twice (duplicate id) -> RED:self-replication. */
    auto p = base_protocol();
    p.teams[1].team_id = p.teams[0].team_id;
    auto ev = evaluate_replication_protocol(p);
    CHECK(ev.status == "RED:self-replication",
          "duplicate team id is RED:self-replication");
    CHECK(ev.rejected && !ev.replicated, "self-replication rejected flags");

    /* Two ids but copied receipt SHA -> RED:self-replication. */
    auto p2 = base_protocol();
    p2.teams[1].receipt_sha256 = p2.teams[0].receipt_sha256;
    auto ev2 = evaluate_replication_protocol(p2);
    CHECK(ev2.status == "RED:self-replication",
          "copied receipt SHA is RED:self-replication");

    /* Shared receipt ref -> RED:self-replication. */
    auto p3 = base_protocol();
    p3.teams[1].receipt_ref = p3.teams[0].receipt_ref;
    auto ev3 = evaluate_replication_protocol(p3);
    CHECK(ev3.status == "RED:self-replication",
          "shared receipt ref is RED:self-replication");
}

void test_shared_host_not_independent() {
    using namespace cyber::metrology;
    auto p = base_protocol();
    p.teams[1].host_id = p.teams[0].host_id;
    /* Keep receipt SHA distinct (host is part of sha string) - rebuild. */
    p.teams[1].receipt_sha256 = sha("receipt-different");
    auto ev = evaluate_replication_protocol(p);
    CHECK(ev.status == "NODATA:not-replicated",
          "shared host stays NODATA:not-replicated");
    CHECK(ev.independent_teams == 1 && ev.independent_hosts == 1,
          "shared host counts one independent host/team");
    CHECK(ev.reason.rfind("shared-host:", 0) == 0,
          "shared-host reason recorded");
}

void test_plane_separation_and_receipts() {
    using namespace cyber::metrology;
    auto p = base_protocol();
    p.teams[0].judge_plane = p.teams[0].producer_plane;
    auto ev = evaluate_replication_protocol(p);
    CHECK(ev.status == "RED:SELF_GRADING",
          "producer==judge rejected RED:SELF_GRADING");

    auto p2 = base_protocol();
    p2.teams[0].receipt_ref.clear();
    auto ev2 = evaluate_replication_protocol(p2);
    CHECK(ev2.status == "RED:receipt-ref-missing",
          "missing receipt ref rejected");

    auto p3 = base_protocol();
    p3.teams[0].receipt_sha256 = "xyz";
    auto ev3 = evaluate_replication_protocol(p3);
    CHECK(ev3.status == "RED:receipt-sha-invalid",
          "invalid receipt SHA rejected");
}

void test_disagreement_and_failure() {
    using namespace cyber::metrology;
    auto p = base_protocol();
    p.teams[1].reproduced = false;
    auto ev = evaluate_replication_protocol(p);
    CHECK(ev.status == "NODATA:not-replicated",
          "failure to replicate demotes to NODATA:not-replicated");
    CHECK(!ev.replicated && !ev.rejected, "disagreement not rejected");
    CHECK(ev.disagreement, "disagreement reported");
    CHECK(ev.reproduced_teams == 1, "reproduced count reflects failure");
}

void test_determinism_and_manifest() {
    using namespace cyber::metrology;
    auto p = base_protocol();
    p.teams.push_back(team("team-c", "host-3",
                           p.prereg.preregistration_sha256, true));
    auto ev1 = evaluate_replication_protocol(p);
    std::string j1 = serialize_replication_evaluation_json(ev1);
    std::string j1b = serialize_replication_evaluation_json(ev1);
    CHECK(j1 == j1b, "serialization is deterministic");

    auto p2 = p;
    std::swap(p2.teams[0], p2.teams[2]);
    auto ev2 = evaluate_replication_protocol(p2);
    std::string j2 = serialize_replication_evaluation_json(ev2);
    CHECK(j1 == j2, "team input order does not change output");
    CHECK(ev1.manifest_sha256 == ev2.manifest_sha256,
          "manifest SHA is order-independent");
    CHECK(ev1.status == "REPLICATED", "three teams replicate");

    ReplicationEvaluation parsed;
    std::string err;
    CHECK(verify_replication_evaluation_json(j1, &parsed, &err),
          "evaluation JSON verifies: " + err);
    CHECK(parsed.status == ev1.status &&
              parsed.manifest_sha256 == ev1.manifest_sha256,
          "parsed evaluation matches");

    /* Tamper the reason string without updating manifest_sha256. */
    std::string tampered = j1;
    const std::string from =
        "\"reason\":\"two-or-more-independent-teams-reproduced\"";
    const std::string to =
        "\"reason\":\"two-or-more-independent-teams-reproduced!\"";
    const auto pos = tampered.find(from);
    CHECK(pos != std::string::npos, "reason field found for tamper test");
    if (pos != std::string::npos) {
        tampered.replace(pos, from.size(), to);
        std::string terr;
        CHECK(!verify_replication_evaluation_json(tampered, nullptr, &terr),
              "tampered replication manifest rejected");
        CHECK(terr == "RED:replication-manifest-tamper",
              "tamper reason typed: " + terr);
    }

    /* Tamper status alone -> flag mismatch / rejection. */
    std::string tampered2 = j1;
    const std::string status_from = "\"status\":\"REPLICATED\"";
    const std::string status_to = "\"status\":\"NODATA:not-replicated\"";
    const auto spos = tampered2.find(status_from);
    if (spos != std::string::npos) {
        tampered2.replace(spos, status_from.size(), status_to);
        std::string terr2;
        CHECK(!verify_replication_evaluation_json(tampered2, nullptr, &terr2),
              "tampered status rejected");
    } else {
        CHECK(false, "status field found for tamper test");
    }

    const std::string digest = replication_preregistration_digest(p.prereg);
    CHECK(is_sha256_hex(digest), "prereg digest is 64 lower hex");
    auto p3 = p;
    p3.prereg.hypothesis = "changed";
    CHECK(replication_preregistration_digest(p3.prereg) != digest,
          "prereg digest changes with design fields");
}

void test_primary_team_validation() {
    using namespace cyber::metrology;
    auto p = base_protocol();
    p.primary_team_id = "team-zzz";
    auto ev = evaluate_replication_protocol(p);
    CHECK(ev.status == "RED:invalid-team-record",
          "unknown primary team id is rejected");
    CHECK(ev.rejected && !ev.replicated, "unknown primary flags");

    auto p2 = base_protocol();
    p2.primary_team_id = "team-b";
    auto ev2 = evaluate_replication_protocol(p2);
    CHECK(ev2.status == "REPLICATED",
          "a declared primary team counts once like any other");
    CHECK(ev2.independent_teams == 2, "primary team is not double-counted");
}

void test_aggregate_between_team_variance() {
    using namespace cyber::metrology;
    auto p = base_protocol();
    p.teams[0].estimate_state = "MEASURED";
    p.teams[0].estimate = 1.0;
    p.teams[0].stderr = 0.5;
    p.teams[0].n = 10;
    p.teams[1].estimate_state = "MEASURED";
    p.teams[1].estimate = 1.2;
    p.teams[1].stderr = 0.5;
    p.teams[1].n = 12;

    auto a = aggregate_replication_protocol(p);
    CHECK(a.state == "MEASURED", "two measured teams aggregate: " + a.state);
    CHECK(a.independent_teams == 2 && a.measured_teams == 2,
          "two independent measured teams");
    CHECK(a.total_n == 22, "total n is summed");
    CHECK(std::abs(a.mean_estimate - 1.1) < 1e-12, "pooled mean");
    CHECK(std::abs(a.between_team_variance - 0.02) < 1e-12,
          "between-team sample variance (k-1)");
    CHECK(std::abs(a.within_team_variance - 0.25) < 1e-12,
          "within-team variance is mean(stderr^2)");
    CHECK(std::abs(a.pooled_stderr - std::sqrt(0.135)) < 1e-12,
          "pooled stderr includes the between-team term");
    CHECK(!a.disagreement, "overlapping intervals do not disagree");
    CHECK(a.reason == "teams-agree-within-intervals", "agreement reason");

    /* Order independence: the aggregate is a function of the set. */
    auto p2 = p;
    std::swap(p2.teams[0], p2.teams[1]);
    auto a2 = aggregate_replication_protocol(p2);
    CHECK(a.manifest_sha256 == a2.manifest_sha256,
          "aggregate manifest is order-independent");

    /* Pooling never drops the between-team term: identical point estimates
     * with different CIs still report the spread of the team estimates. */
    auto p3 = p;
    p3.teams[1].estimate = 3.0;
    p3.teams[1].stderr = 0.1;
    auto a3 = aggregate_replication_protocol(p3);
    CHECK(a3.state == "MEASURED", "disagreeing teams still aggregate");
    CHECK(a3.between_team_variance > 0.0,
          "between-team variance is non-zero for spread estimates");
    CHECK(a3.disagreement, "disjoint 95% intervals report disagreement");
    CHECK(a3.reason == "between-team-disagreement-reported",
          "disagreement is reported, not averaged away");
}

void test_aggregate_typed_absence() {
    using namespace cyber::metrology;
    /* Single team: the claim is not replicated, so it is not aggregated. */
    auto single = base_protocol();
    single.teams.resize(1);
    auto a_single = aggregate_replication_protocol(single);
    CHECK(a_single.state == "NODATA:not-replicated",
          "single team aggregate is NODATA:not-replicated");
    CHECK(a_single.independent_teams == 1,
          "NODATA aggregate still reports the observed team count");

    /* A team with no measurement is typed, never zero-filled. */
    auto missing = base_protocol();
    missing.teams[1].estimate_state = "MEASURED";
    missing.teams[1].estimate = 1.0;
    missing.teams[1].stderr = 0.1;
    missing.teams[1].n = 5;
    auto a_missing = aggregate_replication_protocol(missing);
    CHECK(a_missing.state == "NODATA:unmeasured",
          "unmeasured team is NODATA:unmeasured");
    CHECK(a_missing.reason.rfind("team:team-a:", 0) == 0,
          "typed reason names the unmeasured team: " + a_missing.reason);

    auto declared = base_protocol();
    declared.teams[0].estimate_state = "NODATA:rapl";
    declared.teams[1].estimate_state = "MEASURED";
    declared.teams[1].estimate = 1.0;
    declared.teams[1].stderr = 0.1;
    declared.teams[1].n = 5;
    auto a_declared = aggregate_replication_protocol(declared);
    CHECK(a_declared.state == "NODATA:unmeasured",
          "declared team NODATA propagates as unmeasured");
    CHECK(a_declared.reason.find("NODATA:rapl") != std::string::npos,
          "declared absence reason is preserved: " + a_declared.reason);

    auto neg = base_protocol();
    for (auto& t : neg.teams) {
        t.estimate_state = "MEASURED";
        t.estimate = 1.0;
        t.stderr = 0.1;
        t.n = 5;
    }
    neg.teams[1].stderr = -0.1;
    CHECK(aggregate_replication_protocol(neg).state ==
              "NODATA:invalid-measurement",
          "negative stderr is NODATA:invalid-measurement");
    neg.teams[1].stderr = 0.1;
    neg.teams[1].n = 0;
    CHECK(aggregate_replication_protocol(neg).state ==
              "NODATA:invalid-measurement",
          "n == 0 is NODATA:invalid-measurement");

    /* A rejected protocol is not aggregated at all. */
    auto bad = base_protocol();
    bad.teams[1].receipt_sha256 = bad.teams[0].receipt_sha256;
    auto a_bad = aggregate_replication_protocol(bad);
    CHECK(a_bad.state == "NODATA:not-aggregated",
          "rejected protocol is NODATA:not-aggregated");
    CHECK(a_bad.reason == "RED:self-replication",
          "aggregate reason preserves the rejection");
}

void test_matched_controls() {
    using namespace cyber::metrology;
    const auto p = base_protocol();
    CHECK(evaluate_replication_protocol(p).status == "REPLICATED",
          "base protocol replicates before controls");

    const auto controls = run_replication_matched_controls(p);
    CHECK(controls.size() == 3, "three matched controls");
    CHECK(controls[0].kind == "single-team" &&
              controls[1].kind == "shared-host" &&
              controls[2].kind == "duplicated-receipt",
          "controls are in deterministic order");
    for (const auto& c : controls) {
        CHECK(c.evaluated, "control evaluated: " + c.kind);
        CHECK(c.non_replicated, "control did not replicate: " + c.kind);
        CHECK(c.status != "REPLICATED", "control status is not green: " + c.kind);
    }
    CHECK(controls[0].status == "NODATA:not-replicated",
          "single-team control is NODATA");
    CHECK(controls[1].status.rfind("NODATA:", 0) == 0,
          "shared-host control is NODATA");
    CHECK(controls[2].status == "RED:self-replication",
          "duplicated-receipt control is RED");

    auto single = base_protocol();
    single.teams.resize(1);
    const auto single_controls = run_replication_matched_controls(single);
    CHECK(single_controls[0].evaluated && single_controls[0].non_replicated,
          "single-team control still evaluates on one team");
    CHECK(!single_controls[1].evaluated &&
              single_controls[1].status == "NODATA:not-evaluable",
          "shared-host control is typed NODATA without two teams");
    CHECK(!single_controls[2].evaluated,
          "duplicated-receipt control is typed NODATA without two teams");
}

void test_aggregate_seal_and_tamper() {
    using namespace cyber::metrology;
    auto p = base_protocol();
    for (auto& t : p.teams) {
        t.estimate_state = "MEASURED";
        t.estimate = 1.0 + (t.team_id == "team-b" ? 0.2 : 0.0);
        t.stderr = 0.5;
        t.n = 10;
    }
    const auto a = aggregate_replication_protocol(p);
    const std::string j = serialize_replication_aggregate_json(a);
    CHECK(j == serialize_replication_aggregate_json(a),
          "aggregate serialization is deterministic");

    ReplicationAggregate parsed;
    std::string err;
    CHECK(verify_replication_aggregate_json(j, &parsed, &err),
          "aggregate JSON verifies: " + err);
    CHECK(parsed.manifest_sha256 == a.manifest_sha256 &&
              parsed.state == a.state,
          "parsed aggregate matches");

    std::string tampered = j;
    const std::string from = "\"mean_estimate\":1.1000000000000001";
    const std::string to = "\"mean_estimate\":1.2";
    const auto pos = tampered.find(from);
    CHECK(pos != std::string::npos, "mean field found for tamper test");
    if (pos != std::string::npos) {
        tampered.replace(pos, from.size(), to);
        std::string terr;
        CHECK(!verify_replication_aggregate_json(tampered, nullptr, &terr),
              "tampered aggregate rejected");
        CHECK(terr == "RED:replication-aggregate-manifest-tamper" ||
                  terr == "RED:replication-aggregate-mean-mismatch",
              "tampered aggregate reason typed: " + terr);
    }
}

void test_verify_invariants() {
    using namespace cyber::metrology;
    auto p = base_protocol();
    const std::string j =
        serialize_replication_evaluation_json(evaluate_replication_protocol(p));

    std::string hosts = j;
    const std::string from = "\"independent_hosts\":2";
    const std::string to = "\"independent_hosts\":3";
    const auto pos = hosts.find(from);
    CHECK(pos != std::string::npos, "host count field found");
    if (pos != std::string::npos) {
        hosts.replace(pos, from.size(), to);
        std::string err;
        CHECK(!verify_replication_evaluation_json(hosts, nullptr, &err),
              "host/team mismatch rejected");
        CHECK(err == "RED:replication-host-team-mismatch",
              "host/team mismatch typed: " + err);
    }

    std::string flag = j;
    const std::string ffrom = "\"replicated\":true";
    const std::string fto = "\"replicated\":false";
    const auto fpos = flag.find(ffrom);
    CHECK(fpos != std::string::npos, "replicated flag found");
    if (fpos != std::string::npos) {
        flag.replace(fpos, ffrom.size(), fto);
        std::string err;
        CHECK(!verify_replication_evaluation_json(flag, nullptr, &err),
              "status/flag mismatch rejected");
    }
}

}  // namespace

int main() {
    test_missing_prereg();
    test_single_team_not_replicated();
    test_two_independent_teams_replicated();
    test_self_replication_rejected();
    test_shared_host_not_independent();
    test_plane_separation_and_receipts();
    test_disagreement_and_failure();
    test_determinism_and_manifest();
    test_primary_team_validation();
    test_aggregate_between_team_variance();
    test_aggregate_typed_absence();
    test_matched_controls();
    test_aggregate_seal_and_tamper();
    test_verify_invariants();

    if (g_failed != 0) {
        std::cerr << "[FAIL] replication_protocol checks=" << g_checks
                  << " failed=" << g_failed << "\n";
        return 1;
    }
    std::cout << "[PASS] replication_protocol checks=" << g_checks << "\n";
    return 0;
}
