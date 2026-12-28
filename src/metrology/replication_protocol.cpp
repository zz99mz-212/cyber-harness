#include "cyber/replication_protocol.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::metrology {
namespace {

std::string json_quote(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 2);
    out.push_back('"');
    for (unsigned char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

std::string arr_json(const std::vector<std::string>& items) {
    std::string out = "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out += ",";
        out += json_quote(items[i]);
    }
    out += "]";
    return out;
}

std::string bool_json(bool b) { return b ? "true" : "false"; }

std::string payload_for(const ReplicationEvaluation& ev) {
    std::string out = "{";
    out += "\"schema\":" + json_quote(ev.schema);
    out += ",\"status\":" + json_quote(ev.status);
    out += ",\"replicated\":" + bool_json(ev.replicated);
    out += ",\"rejected\":" + bool_json(ev.rejected);
    out += ",\"disagreement\":" + bool_json(ev.disagreement);
    out += ",\"total_teams\":" + std::to_string(ev.total_teams);
    out += ",\"independent_teams\":" + std::to_string(ev.independent_teams);
    out += ",\"independent_hosts\":" + std::to_string(ev.independent_hosts);
    out += ",\"reproduced_teams\":" + std::to_string(ev.reproduced_teams);
    out += ",\"team_ids\":" + arr_json(ev.team_ids);
    out += ",\"host_ids\":" + arr_json(ev.host_ids);
    out += ",\"receipt_refs\":" + arr_json(ev.receipt_refs);
    out += ",\"receipt_sha256s\":" + arr_json(ev.receipt_sha256s);
    out += ",\"reason\":" + json_quote(ev.reason);
    out += "}";
    return out;
}

ReplicationEvaluation finish(ReplicationEvaluation ev) {
    ev.manifest_sha256 = cyber::core::sha256_hex(payload_for(ev));
    return ev;
}

ReplicationEvaluation reject(ReplicationEvaluation ev, std::string status,
                             std::string reason) {
    ev.status = std::move(status);
    ev.reason = std::move(reason);
    ev.replicated = false;
    ev.rejected = true;
    ev.independent_teams = 0;
    ev.independent_hosts = 0;
    ev.reproduced_teams = 0;
    return finish(std::move(ev));
}

std::string prereg_payload(const ReplicationPreregistration& p) {
    std::string out = "{";
    out += "\"experiment_id\":" + json_quote(p.experiment_id);
    out += ",\"hypothesis\":" + json_quote(p.hypothesis);
    out += ",\"primary_endpoint\":" + json_quote(p.primary_endpoint);
    out += ",\"script_sha256\":" + json_quote(p.script_sha256);
    out += "}";
    return out;
}

bool has_prefix(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

/* Round-trip representation: %.17g parses back to the same double. */
std::string double_json(double v) {
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%.17g", v);
    return buf;
}

std::string arr_json_doubles(const std::vector<double>& items) {
    std::string out = "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out += ",";
        out += double_json(items[i]);
    }
    out += "]";
    return out;
}

std::string aggregate_payload_for(const ReplicationAggregate& a) {
    std::string out = "{";
    out += "\"schema\":" + json_quote(a.schema);
    out += ",\"state\":" + json_quote(a.state);
    out += ",\"reason\":" + json_quote(a.reason);
    out += ",\"independent_teams\":" + std::to_string(a.independent_teams);
    out += ",\"measured_teams\":" + std::to_string(a.measured_teams);
    out += ",\"total_n\":" + std::to_string(a.total_n);
    out += ",\"mean_estimate\":" + double_json(a.mean_estimate);
    out += ",\"between_team_variance\":" + double_json(a.between_team_variance);
    out += ",\"within_team_variance\":" + double_json(a.within_team_variance);
    out += ",\"pooled_estimate\":" + double_json(a.pooled_estimate);
    out += ",\"pooled_stderr\":" + double_json(a.pooled_stderr);
    out += ",\"disagreement\":" + bool_json(a.disagreement);
    out += ",\"team_ids\":" + arr_json(a.team_ids);
    out += ",\"estimates\":" + arr_json_doubles(a.estimates);
    out += ",\"stderrs\":" + arr_json_doubles(a.stderrs);
    out += "}";
    return out;
}

ReplicationAggregate finish_aggregate(ReplicationAggregate a) {
    a.manifest_sha256 = cyber::core::sha256_hex(aggregate_payload_for(a));
    return a;
}

bool read_number_array(const cyber::json::Value& object, std::string_view key,
                       std::vector<double>* out) {
    const cyber::json::Value* v = object.find(key);
    if (v == nullptr ||
        v->kind != cyber::json::Value::Kind::Array) {
        return false;
    }
    std::vector<double> values;
    values.reserve(v->items.size());
    for (const auto& item : v->items) {
        if (item.kind != cyber::json::Value::Kind::Number) return false;
        values.push_back(item.number);
    }
    if (out) *out = std::move(values);
    return true;
}

bool close_enough(double a, double b) {
    const double scale = std::max({1.0, std::fabs(a), std::fabs(b)});
    return std::fabs(a - b) <= 1e-12 * scale;
}

}  // namespace

bool is_sha256_hex(std::string_view text) noexcept {
    if (text.size() != 64) return false;
    for (char c : text) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

std::string replication_preregistration_digest(
    const ReplicationPreregistration& prereg) {
    return cyber::core::sha256_hex(prereg_payload(prereg));
}

ReplicationEvaluation evaluate_replication_protocol(
    const ReplicationProtocol& protocol) {
    ReplicationEvaluation ev;
    ev.schema = kReplicationProtocolSchema;

    std::vector<ReplicationTeamResult> teams = protocol.teams;
    std::sort(teams.begin(), teams.end(),
              [](const ReplicationTeamResult& a,
                 const ReplicationTeamResult& b) {
                  if (a.team_id != b.team_id) return a.team_id < b.team_id;
                  if (a.host_id != b.host_id) return a.host_id < b.host_id;
                  if (a.receipt_sha256 != b.receipt_sha256)
                      return a.receipt_sha256 < b.receipt_sha256;
                  return a.receipt_ref < b.receipt_ref;
              });

    ev.total_teams = teams.size();
    for (const auto& t : teams) {
        ev.team_ids.push_back(t.team_id);
        ev.host_ids.push_back(t.host_id);
        ev.receipt_refs.push_back(t.receipt_ref);
        ev.receipt_sha256s.push_back(t.receipt_sha256);
    }

    if (!protocol.schema.empty() &&
        protocol.schema != kReplicationProtocolSchema) {
        return reject(std::move(ev), "RED:invalid-protocol-schema",
                      "schema:" + protocol.schema);
    }

    if (protocol.prereg.preregistration_sha256.empty()) {
        return reject(std::move(ev), "RED:NO_PREREG",
                      "missing-preregistration-sha");
    }
    if (!is_sha256_hex(protocol.prereg.preregistration_sha256)) {
        return reject(std::move(ev), "RED:prereg-sha-invalid",
                      "preregistration-sha-not-64-lower-hex");
    }
    if (teams.empty()) {
        ev.status = "NODATA:not-replicated";
        ev.reason = "no-teams";
        ev.replicated = false;
        ev.rejected = false;
        return finish(std::move(ev));
    }

    std::set<std::string> team_ids;
    std::set<std::string> receipt_refs;
    std::set<std::string> receipt_shas;
    for (const auto& t : teams) {
        if (t.team_id.empty()) {
            return reject(std::move(ev), "RED:invalid-team-record",
                          "empty-team-id");
        }
        if (t.host_id.empty()) {
            return reject(std::move(ev), "RED:invalid-team-record",
                          "empty-host-id:" + t.team_id);
        }
        if (t.producer_plane.empty() || t.judge_plane.empty()) {
            return reject(std::move(ev), "RED:invalid-team-record",
                          "missing-planes:" + t.team_id);
        }
        if (t.producer_plane == t.judge_plane) {
            return reject(std::move(ev), "RED:SELF_GRADING",
                          "producer-equals-judge:" + t.team_id);
        }
        if (t.preregistration_sha256.empty()) {
            return reject(std::move(ev), "RED:NO_PREREG",
                          "team-missing-preregistration:" + t.team_id);
        }
        if (!is_sha256_hex(t.preregistration_sha256)) {
            return reject(std::move(ev), "RED:prereg-sha-invalid",
                          "team-prereg-sha-not-64-lower-hex:" + t.team_id);
        }
        if (t.preregistration_sha256 !=
            protocol.prereg.preregistration_sha256) {
            return reject(std::move(ev), "RED:prereg-sha-mismatch",
                          "team-prereg-mismatch:" + t.team_id);
        }
        if (t.receipt_ref.empty()) {
            return reject(std::move(ev), "RED:receipt-ref-missing",
                          t.team_id);
        }
        if (!is_sha256_hex(t.receipt_sha256)) {
            return reject(std::move(ev), "RED:receipt-sha-invalid",
                          t.team_id);
        }
        if (!team_ids.insert(t.team_id).second) {
            return reject(std::move(ev), "RED:self-replication",
                          "duplicate-team-id:" + t.team_id);
        }
        if (!receipt_refs.insert(t.receipt_ref).second) {
            return reject(std::move(ev), "RED:self-replication",
                          "duplicate-receipt-ref:" + t.team_id);
        }
        if (!receipt_shas.insert(t.receipt_sha256).second) {
            return reject(std::move(ev), "RED:self-replication",
                          "duplicate-receipt-sha256:" + t.team_id);
        }
    }

    if (!protocol.primary_team_id.empty() &&
        !team_ids.count(protocol.primary_team_id)) {
        return reject(std::move(ev), "RED:invalid-team-record",
                      "primary-team-unknown:" + protocol.primary_team_id);
    }

    /* Independent teams require distinct team ids (checked above) and
     * distinct hosts. Keep the first team per host in deterministic order. */
    std::map<std::string, std::string> host_owner;
    std::string shared_host_reason;
    std::size_t accepted = 0;
    std::size_t reproduced = 0;
    bool any_failed = false;
    bool any_ok = false;
    for (const auto& t : teams) {
        const auto [it, inserted] = host_owner.emplace(t.host_id, t.team_id);
        if (!inserted) {
            if (shared_host_reason.empty()) {
                shared_host_reason =
                    "shared-host:" + t.host_id + ":" + it->second + "," +
                    t.team_id;
            }
            continue;
        }
        ++accepted;
        if (t.reproduced) {
            ++reproduced;
            any_ok = true;
        } else {
            any_failed = true;
        }
    }
    ev.independent_teams = accepted;
    ev.independent_hosts = host_owner.size();
    ev.reproduced_teams = reproduced;

    if (accepted < 2) {
        ev.status = "NODATA:not-replicated";
        ev.replicated = false;
        ev.rejected = false;
        if (!shared_host_reason.empty())
            ev.reason = shared_host_reason;
        else if (accepted == 1)
            ev.reason = "single-team";
        else
            ev.reason = "no-independent-team";
        return finish(std::move(ev));
    }

    if (any_failed || reproduced < accepted) {
        ev.status = "NODATA:not-replicated";
        ev.replicated = false;
        ev.rejected = false;
        ev.disagreement = any_failed && any_ok;
        ev.reason = ev.disagreement ? "teams-disagree"
                                    : "independent-team-failed-to-reproduce";
        return finish(std::move(ev));
    }

    ev.status = "REPLICATED";
    ev.replicated = true;
    ev.rejected = false;
    ev.disagreement = false;
    ev.reason = "two-or-more-independent-teams-reproduced";
    return finish(std::move(ev));
}

ReplicationAggregate aggregate_replication_protocol(
    const ReplicationProtocol& protocol) {
    ReplicationAggregate a;
    a.schema = kReplicationProtocolSchema;

    const ReplicationEvaluation ev = evaluate_replication_protocol(protocol);
    if (ev.rejected) {
        a.state = "NODATA:not-aggregated";
        a.reason = ev.status;
        return finish_aggregate(std::move(a));
    }

    /* Same independence rule as the evaluator: first team per host in the
     * deterministic (team_id, host_id, receipt_sha256, receipt_ref) order. */
    std::vector<ReplicationTeamResult> teams = protocol.teams;
    std::sort(teams.begin(), teams.end(),
              [](const ReplicationTeamResult& x,
                 const ReplicationTeamResult& y) {
                  if (x.team_id != y.team_id) return x.team_id < y.team_id;
                  if (x.host_id != y.host_id) return x.host_id < y.host_id;
                  if (x.receipt_sha256 != y.receipt_sha256)
                      return x.receipt_sha256 < y.receipt_sha256;
                  return x.receipt_ref < y.receipt_ref;
              });
    std::set<std::string> hosts;
    std::vector<ReplicationTeamResult> independent;
    for (const auto& t : teams) {
        if (hosts.insert(t.host_id).second) independent.push_back(t);
    }
    a.independent_teams = independent.size();

    if (!ev.replicated) {
        a.state = "NODATA:not-replicated";
        a.reason = ev.reason;
        return finish_aggregate(std::move(a));
    }

    for (const auto& t : independent) {
        if (t.estimate_state.empty()) {
            a.state = "NODATA:unmeasured";
            a.reason = "team:" + t.team_id + ":no-estimate";
            return finish_aggregate(std::move(a));
        }
        if (t.estimate_state != "MEASURED") {
            a.state = "NODATA:unmeasured";
            a.reason = "team:" + t.team_id + ":" + t.estimate_state;
            return finish_aggregate(std::move(a));
        }
        if (!std::isfinite(t.estimate) || !std::isfinite(t.stderr) ||
            t.stderr < 0.0 || t.n == 0) {
            a.state = "NODATA:invalid-measurement";
            a.reason = "team:" + t.team_id;
            return finish_aggregate(std::move(a));
        }
        a.team_ids.push_back(t.team_id);
        a.estimates.push_back(t.estimate);
        a.stderrs.push_back(t.stderr);
        a.total_n += t.n;
    }

    const std::size_t k = independent.size();
    a.measured_teams = k;
    double sum = 0.0;
    for (double x : a.estimates) sum += x;
    a.mean_estimate = sum / static_cast<double>(k);
    a.pooled_estimate = a.mean_estimate;

    double between_ss = 0.0;
    for (double x : a.estimates) {
        const double d = x - a.mean_estimate;
        between_ss += d * d;
    }
    a.between_team_variance =
        k > 1 ? between_ss / static_cast<double>(k - 1) : 0.0;

    double within_sum = 0.0;
    for (double s : a.stderrs) within_sum += s * s;
    a.within_team_variance = within_sum / static_cast<double>(k);

    a.pooled_stderr = std::sqrt(
        (a.within_team_variance + a.between_team_variance) /
        static_cast<double>(k));

    for (std::size_t i = 0; i < k && !a.disagreement; ++i) {
        for (std::size_t j = i + 1; j < k; ++j) {
            const double lo_i = a.estimates[i] - 1.96 * a.stderrs[i];
            const double hi_i = a.estimates[i] + 1.96 * a.stderrs[i];
            const double lo_j = a.estimates[j] - 1.96 * a.stderrs[j];
            const double hi_j = a.estimates[j] + 1.96 * a.stderrs[j];
            if (hi_i < lo_j || hi_j < lo_i) {
                a.disagreement = true;
                break;
            }
        }
    }

    a.state = "MEASURED";
    a.reason = a.disagreement ? "between-team-disagreement-reported"
                              : "teams-agree-within-intervals";
    return finish_aggregate(std::move(a));
}

std::vector<ReplicationMatchedControl> run_replication_matched_controls(
    const ReplicationProtocol& protocol) {
    std::vector<ReplicationMatchedControl> controls;

    std::vector<ReplicationTeamResult> teams = protocol.teams;
    std::sort(teams.begin(), teams.end(),
              [](const ReplicationTeamResult& x,
                 const ReplicationTeamResult& y) {
                  if (x.team_id != y.team_id) return x.team_id < y.team_id;
                  if (x.host_id != y.host_id) return x.host_id < y.host_id;
                  if (x.receipt_sha256 != y.receipt_sha256)
                      return x.receipt_sha256 < y.receipt_sha256;
                  return x.receipt_ref < y.receipt_ref;
              });

    auto record = [&controls](std::string kind, bool evaluated,
                              const ReplicationProtocol& p) {
        ReplicationMatchedControl c;
        c.kind = std::move(kind);
        c.evaluated = evaluated;
        if (evaluated) {
            c.status = evaluate_replication_protocol(p).status;
            c.non_replicated = c.status != "REPLICATED";
        } else {
            c.status = "NODATA:not-evaluable";
        }
        controls.push_back(std::move(c));
    };

    /* Destroy one independence property at a time; each control must fail to
     * replicate. A control is never a pass by declaration. */
    {
        ReplicationProtocol p = protocol;
        p.teams.clear();
        if (!teams.empty()) p.teams.push_back(teams.front());
        record("single-team", !teams.empty(), p);
    }
    {
        ReplicationProtocol p = protocol;
        p.teams = teams;
        if (teams.size() >= 2) {
            for (auto& t : p.teams) t.host_id = teams.front().host_id;
        }
        record("shared-host", teams.size() >= 2, p);
    }
    {
        ReplicationProtocol p = protocol;
        p.teams = teams;
        if (teams.size() >= 2) {
            p.teams[1].receipt_ref = p.teams[0].receipt_ref;
            p.teams[1].receipt_sha256 = p.teams[0].receipt_sha256;
        }
        record("duplicated-receipt", teams.size() >= 2, p);
    }
    return controls;
}

std::string replication_evaluation_canonical_payload(
    const ReplicationEvaluation& evaluation) {
    return payload_for(evaluation);
}

std::string replication_aggregate_canonical_payload(
    const ReplicationAggregate& aggregate) {
    return aggregate_payload_for(aggregate);
}

std::string serialize_replication_evaluation_json(
    const ReplicationEvaluation& evaluation_in) {
    ReplicationEvaluation ev = evaluation_in;
    ev.manifest_sha256 = cyber::core::sha256_hex(payload_for(ev));
    std::string out = payload_for(ev);
    if (!out.empty() && out.back() == '}') out.pop_back();
    out += ",\"manifest_sha256\":" + json_quote(ev.manifest_sha256) + "}";
    return out;
}

std::string serialize_replication_aggregate_json(
    const ReplicationAggregate& aggregate_in) {
    ReplicationAggregate a = aggregate_in;
    a.manifest_sha256 = cyber::core::sha256_hex(aggregate_payload_for(a));
    std::string out = aggregate_payload_for(a);
    if (!out.empty() && out.back() == '}') out.pop_back();
    out += ",\"manifest_sha256\":" + json_quote(a.manifest_sha256) + "}";
    return out;
}

bool verify_replication_evaluation_json(std::string_view json,
                                        ReplicationEvaluation* out,
                                        std::string* error) {
    auto fail = [&](std::string r) {
        if (error) *error = std::move(r);
        return false;
    };
    const auto parsed = cyber::json::parse(json, 32);
    if (!parsed.ok) {
        return fail(std::string("RED:replication-json-parse-error:") +
                    cyber::json::parse_error_name(parsed.error));
    }
    const auto& root = parsed.value;
    if (root.kind != cyber::json::Value::Kind::Object)
        return fail("RED:replication-json-not-object");

    ReplicationEvaluation ev;
    if (!cyber::json::read_string(root, "schema", &ev.schema) ||
        ev.schema != kReplicationProtocolSchema)
        return fail("RED:replication-schema-unknown");
    if (!cyber::json::read_string(root, "status", &ev.status))
        return fail("NODATA:replication-field-absent:status");
    if (!cyber::json::read_bool(root, "replicated", &ev.replicated) ||
        !cyber::json::read_bool(root, "rejected", &ev.rejected) ||
        !cyber::json::read_bool(root, "disagreement", &ev.disagreement))
        return fail("RED:replication-field-type");
    if (!cyber::json::read_size(root, "total_teams", &ev.total_teams) ||
        !cyber::json::read_size(root, "independent_teams",
                                &ev.independent_teams) ||
        !cyber::json::read_size(root, "independent_hosts",
                                &ev.independent_hosts) ||
        !cyber::json::read_size(root, "reproduced_teams",
                                &ev.reproduced_teams))
        return fail("NODATA:replication-field-absent:counts");
    if (!cyber::json::read_strings(root, "team_ids", &ev.team_ids) ||
        !cyber::json::read_strings(root, "host_ids", &ev.host_ids) ||
        !cyber::json::read_strings(root, "receipt_refs", &ev.receipt_refs) ||
        !cyber::json::read_strings(root, "receipt_sha256s",
                                   &ev.receipt_sha256s))
        return fail("NODATA:replication-field-absent:arrays");
    if (!cyber::json::read_string(root, "reason", &ev.reason))
        return fail("NODATA:replication-field-absent:reason");
    std::string stored;
    if (!cyber::json::read_string(root, "manifest_sha256", &stored))
        return fail("NODATA:replication-field-absent:manifest_sha256");
    if (!is_sha256_hex(stored))
        return fail("RED:replication-manifest-sha-invalid");

    if (ev.team_ids.size() != ev.total_teams ||
        ev.host_ids.size() != ev.total_teams ||
        ev.receipt_refs.size() != ev.total_teams ||
        ev.receipt_sha256s.size() != ev.total_teams)
        return fail("RED:replication-array-count-mismatch");
    if (ev.replicated != (ev.status == "REPLICATED"))
        return fail("RED:replication-status-flag-mismatch");
    if (ev.replicated && ev.independent_teams < 2)
        return fail("RED:replication-claims-without-two-teams");

    static const std::set<std::string> kStatuses = {
        "REPLICATED",
        "NODATA:not-replicated",
        "RED:NO_PREREG",
        "RED:prereg-sha-mismatch",
        "RED:self-replication",
        "RED:SELF_GRADING",
        "RED:receipt-ref-missing",
        "RED:receipt-sha-invalid",
        "RED:invalid-team-record",
        "RED:prereg-sha-invalid",
        "RED:invalid-protocol-schema",
    };
    if (!kStatuses.count(ev.status))
        return fail("RED:replication-status-unknown");
    if (ev.replicated && ev.rejected)
        return fail("RED:replication-replicated-and-rejected");
    if (has_prefix(ev.status, "RED:") != ev.rejected)
        return fail("RED:replication-rejected-flag-mismatch");
    if (ev.independent_hosts != ev.independent_teams)
        return fail("RED:replication-host-team-mismatch");
    if (ev.reproduced_teams > ev.independent_teams ||
        ev.independent_teams > ev.total_teams)
        return fail("RED:replication-count-inconsistent");
    for (std::size_t i = 1; i < ev.team_ids.size(); ++i) {
        if (ev.team_ids[i - 1] > ev.team_ids[i])
            return fail("RED:replication-team-order");
    }
    if (ev.replicated) {
        if (ev.total_teams != ev.independent_teams ||
            ev.independent_hosts != ev.total_teams ||
            ev.reproduced_teams != ev.independent_teams)
            return fail("RED:replication-fabricated-independence");
        if (ev.disagreement)
            return fail("RED:replication-replicated-with-disagreement");
        if (std::set<std::string>(ev.team_ids.begin(), ev.team_ids.end()).size() !=
                ev.total_teams ||
            std::set<std::string>(ev.host_ids.begin(), ev.host_ids.end()).size() !=
                ev.total_teams ||
            std::set<std::string>(ev.receipt_refs.begin(),
                                  ev.receipt_refs.end()).size() != ev.total_teams ||
            std::set<std::string>(ev.receipt_sha256s.begin(),
                                  ev.receipt_sha256s.end()).size() !=
                ev.total_teams)
            return fail("RED:replication-duplicate-identity-in-replicated");
    }

    const std::string expect = cyber::core::sha256_hex(payload_for(ev));
    if (expect != stored)
        return fail("RED:replication-manifest-tamper");
    ev.manifest_sha256 = stored;
    if (out) *out = std::move(ev);
    if (error) error->clear();
    return true;
}

bool verify_replication_aggregate_json(std::string_view json,
                                       ReplicationAggregate* out,
                                       std::string* error) {
    auto fail = [&](std::string r) {
        if (error) *error = std::move(r);
        return false;
    };
    const auto parsed = cyber::json::parse(json, 32);
    if (!parsed.ok) {
        return fail(std::string("RED:replication-aggregate-json-parse-error:") +
                    cyber::json::parse_error_name(parsed.error));
    }
    const auto& root = parsed.value;
    if (root.kind != cyber::json::Value::Kind::Object)
        return fail("RED:replication-aggregate-json-not-object");

    ReplicationAggregate a;
    if (!cyber::json::read_string(root, "schema", &a.schema) ||
        a.schema != kReplicationProtocolSchema)
        return fail("RED:replication-aggregate-schema-unknown");
    if (!cyber::json::read_string(root, "state", &a.state))
        return fail("NODATA:replication-aggregate-field-absent:state");
    if (!cyber::json::read_string(root, "reason", &a.reason))
        return fail("NODATA:replication-aggregate-field-absent:reason");
    if (!cyber::json::read_size(root, "independent_teams",
                                &a.independent_teams) ||
        !cyber::json::read_size(root, "measured_teams", &a.measured_teams) ||
        !cyber::json::read_size(root, "total_n", &a.total_n))
        return fail("NODATA:replication-aggregate-field-absent:counts");
    if (!cyber::json::read_number(root, "mean_estimate", &a.mean_estimate) ||
        !cyber::json::read_number(root, "between_team_variance",
                                  &a.between_team_variance) ||
        !cyber::json::read_number(root, "within_team_variance",
                                  &a.within_team_variance) ||
        !cyber::json::read_number(root, "pooled_estimate",
                                  &a.pooled_estimate) ||
        !cyber::json::read_number(root, "pooled_stderr", &a.pooled_stderr))
        return fail("NODATA:replication-aggregate-field-absent:numbers");
    if (!cyber::json::read_bool(root, "disagreement", &a.disagreement))
        return fail("NODATA:replication-aggregate-field-absent:disagreement");
    if (!cyber::json::read_strings(root, "team_ids", &a.team_ids) ||
        !read_number_array(root, "estimates", &a.estimates) ||
        !read_number_array(root, "stderrs", &a.stderrs))
        return fail("NODATA:replication-aggregate-field-absent:arrays");

    std::string stored;
    if (!cyber::json::read_string(root, "manifest_sha256", &stored))
        return fail("NODATA:replication-aggregate-field-absent:manifest_sha256");
    if (!is_sha256_hex(stored))
        return fail("RED:replication-aggregate-manifest-sha-invalid");

    if (a.state != "MEASURED" && !has_prefix(a.state, "NODATA:"))
        return fail("RED:replication-aggregate-state-unknown");
    if (a.team_ids.size() != a.estimates.size() ||
        a.team_ids.size() != a.stderrs.size())
        return fail("RED:replication-aggregate-array-count-mismatch");

    if (a.state == "MEASURED") {
        const std::size_t k = a.team_ids.size();
        if (a.independent_teams < 2 || k != a.measured_teams ||
            k != a.independent_teams)
            return fail("RED:replication-aggregate-fabricated-teams");
        double sum = 0.0;
        for (double x : a.estimates) sum += x;
        const double mean = sum / static_cast<double>(k);
        if (!close_enough(mean, a.mean_estimate) ||
            !close_enough(mean, a.pooled_estimate))
            return fail("RED:replication-aggregate-mean-mismatch");
        double between_ss = 0.0;
        for (double x : a.estimates) {
            const double d = x - mean;
            between_ss += d * d;
        }
        const double between = between_ss / static_cast<double>(k - 1);
        double within_sum = 0.0;
        for (double s : a.stderrs) within_sum += s * s;
        const double within = within_sum / static_cast<double>(k);
        const double pooled =
            std::sqrt((within + between) / static_cast<double>(k));
        if (!close_enough(between, a.between_team_variance) ||
            !close_enough(within, a.within_team_variance) ||
            !close_enough(pooled, a.pooled_stderr))
            return fail("RED:replication-aggregate-variance-mismatch");
        bool disagreement = false;
        for (std::size_t i = 0; i < k && !disagreement; ++i) {
            for (std::size_t j = i + 1; j < k; ++j) {
                const double lo_i = a.estimates[i] - 1.96 * a.stderrs[i];
                const double hi_i = a.estimates[i] + 1.96 * a.stderrs[i];
                const double lo_j = a.estimates[j] - 1.96 * a.stderrs[j];
                const double hi_j = a.estimates[j] + 1.96 * a.stderrs[j];
                if (hi_i < lo_j || hi_j < lo_i) {
                    disagreement = true;
                    break;
                }
            }
        }
        if (disagreement != a.disagreement)
            return fail("RED:replication-aggregate-disagreement-mismatch");
    } else if (a.measured_teams != 0 || !a.team_ids.empty() ||
               !a.estimates.empty() || !a.stderrs.empty() ||
               a.disagreement) {
        return fail("RED:replication-aggregate-nodata-with-measurements");
    }

    const std::string expect = cyber::core::sha256_hex(aggregate_payload_for(a));
    if (expect != stored)
        return fail("RED:replication-aggregate-manifest-tamper");
    a.manifest_sha256 = stored;
    if (out) *out = std::move(a);
    if (error) error->clear();
    return true;
}

}  // namespace cyber::metrology
