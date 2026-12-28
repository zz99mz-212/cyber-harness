#pragma once

/*
 * Plan 15 multi-team replication protocol.
 *
 * A claim is only replicated (`status == "REPLICATED"`) when:
 *   - a pre-registration SHA-256 is present and every team cites the same
 *     SHA (`RED:NO_PREREG` / `RED:prereg-sha-mismatch` otherwise),
 *   - every team is internally separated (producer_plane != judge_plane;
 *     `RED:SELF_GRADING` otherwise), and carries a receipt ref + receipt SHA,
 *   - at least two independent teams ran on distinct hosts with distinct
 *     receipts (single-team or shared-host results stay
 *     `NODATA:not-replicated`; duplicate team ids / copied receipts are
 *     rejected as `RED:self-replication`),
 *   - every independent team reproduced; any failure or disagreement demotes
 *     the claim to `NODATA:not-replicated` (disagreement is reported, never
 *     averaged away).
 *
 * Output is deterministic: teams are ordered by (team_id, host_id,
 * receipt_sha256), the canonical payload is hashed, and the manifest SHA is
 * verified on parse (tamper rejected with `RED:replication-manifest-tamper`).
 */

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

inline constexpr char kReplicationProtocolSchema[] = "cyber.replication_protocol.v1";

struct ReplicationPreregistration {
    std::string experiment_id;
    std::string hypothesis;
    std::string primary_endpoint;
    std::string script_sha256;
    /* SHA-256 of the committed preregistration record. Required. */
    std::string preregistration_sha256;
};

struct ReplicationTeamResult {
    std::string team_id;
    std::string producer_plane;
    std::string judge_plane;
    std::string host_id;
    std::string preregistration_sha256;
    std::string receipt_ref;
    /* SHA-256 of the team's own sealed receipt. Required, 64 lowercase hex. */
    std::string receipt_sha256;
    bool reproduced = false;

    /* Optional measured endpoint used by aggregate_replication_protocol().
     * estimate_state is "MEASURED" (finite estimate, finite non-negative
     * stderr, n > 0) or "NODATA:<reason>". An empty state is unmeasured: the
     * aggregate reports typed NODATA and never invents a number. */
    std::string estimate_state;
    double estimate = 0.0;
    double stderr = 0.0;
    std::size_t n = 0;
};

struct ReplicationProtocol {
    std::string schema{kReplicationProtocolSchema};
    ReplicationPreregistration prereg;
    /* Optional primary team id; it is counted once like any other team. */
    std::string primary_team_id;
    std::vector<ReplicationTeamResult> teams;
};

struct ReplicationEvaluation {
    std::string schema{kReplicationProtocolSchema};
    /* REPLICATED | NODATA:not-replicated | RED:NO_PREREG |
     * RED:prereg-sha-mismatch | RED:self-replication | RED:SELF_GRADING |
     * RED:receipt-ref-missing | RED:receipt-sha-invalid |
     * RED:invalid-team-record | RED:prereg-sha-invalid */
    std::string status;
    bool replicated = false;
    bool rejected = false;
    bool disagreement = false;
    std::size_t total_teams = 0;
    std::size_t independent_teams = 0;
    std::size_t independent_hosts = 0;
    std::size_t reproduced_teams = 0;
    std::vector<std::string> team_ids;
    std::vector<std::string> host_ids;
    std::vector<std::string> receipt_refs;
    std::vector<std::string> receipt_sha256s;
    std::string reason;
    std::string manifest_sha256;
};

/* Deterministic pooled summary of the independent team measurements
 * (Plan 15 §6.1: "if pooled, with a between-team variance term").
 *
 * Only the independent set (first team per host, same rule as the evaluator)
 * contributes. state is:
 *   - "NODATA:not-aggregated:<status>" when the protocol is rejected,
 *   - "NODATA:not-replicated" when fewer than two independent teams ran,
 *   - "NODATA:unmeasured" when an independent team has no MEASURED estimate
 *     (the reason names the team and its declared absence),
 *   - "NODATA:invalid-measurement" for a non-finite/negative stderr or n == 0,
 *   - "MEASURED" otherwise, with the random-effects terms
 *     within_team_variance = mean(stderr^2),
 *     between_team_variance = sample variance (k-1) of the team estimates,
 *     pooled_stderr = sqrt((within + between) / k).
 * disagreement is true when two team 95% intervals do not overlap; the pooled
 * number is still reported, but never as agreement. */
struct ReplicationAggregate {
    std::string schema{kReplicationProtocolSchema};
    std::string state;
    std::string reason;
    std::size_t independent_teams = 0;
    std::size_t measured_teams = 0;
    std::size_t total_n = 0;
    double mean_estimate = 0.0;
    double between_team_variance = 0.0;
    double within_team_variance = 0.0;
    double pooled_estimate = 0.0;
    double pooled_stderr = 0.0;
    bool disagreement = false;
    std::vector<std::string> team_ids;
    std::vector<double> estimates;
    std::vector<double> stderrs;
    std::string manifest_sha256;
};

/* Matched negative control for a replication claim: the same protocol is
 * re-run with one independence property destroyed. A control is only a pass
 * when it was evaluated AND did not replicate; an unevaluated control is
 * typed NODATA, never a silent pass. */
struct ReplicationMatchedControl {
    std::string kind;    /* single-team | shared-host | duplicated-receipt */
    std::string status;  /* evaluation status observed on the control */
    bool evaluated = false;
    bool non_replicated = false;
};

/* Deterministic digest of the preregistration design fields (does not include
 * preregistration_sha256 itself). Helper for callers that want to seal a
 * preregistration record. */
std::string replication_preregistration_digest(
    const ReplicationPreregistration& prereg);

ReplicationEvaluation evaluate_replication_protocol(
    const ReplicationProtocol& protocol);

ReplicationAggregate aggregate_replication_protocol(
    const ReplicationProtocol& protocol);

std::vector<ReplicationMatchedControl> run_replication_matched_controls(
    const ReplicationProtocol& protocol);

std::string replication_evaluation_canonical_payload(
    const ReplicationEvaluation& evaluation);

std::string replication_aggregate_canonical_payload(
    const ReplicationAggregate& aggregate);

std::string serialize_replication_evaluation_json(
    const ReplicationEvaluation& evaluation);

std::string serialize_replication_aggregate_json(
    const ReplicationAggregate& aggregate);

bool verify_replication_evaluation_json(std::string_view json,
                                        ReplicationEvaluation* out,
                                        std::string* error);

bool verify_replication_aggregate_json(std::string_view json,
                                       ReplicationAggregate* out,
                                       std::string* error);

bool is_sha256_hex(std::string_view text) noexcept;

}  // namespace cyber::metrology
