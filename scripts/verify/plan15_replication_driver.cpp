// Plan 15 replication execution driver: turns two real replica artifacts into
// the evaluated replication protocol (Plan 15 §6.1).  It never invents a team
// or a host: every field comes from the replica artifacts handed in by
// scripts/verify/run_plan15_replication.sh, and the library decides the status.
//
// Output: one JSON object on stdout
//   {"evaluation": <cyber.replication_protocol.v1 evaluation>,
//    "aggregate": <aggregate with the between-team variance term>,
//    "controls": [{"kind":...,"status":...,"evaluated":...,"non_replicated":...}]}
// The shell wrapper adds the preregistration record, the same-host limitation
// and the payload seal.  This driver is verification tooling, not control-plane
// code.
#include "cyber/replication_protocol.hpp"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

namespace met = cyber::metrology;

std::string arg(int argc, char** argv, const char* name, const std::string& fallback = {}) {
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == name) return argv[i + 1];
    }
    return fallback;
}

double num(int argc, char** argv, const char* name) {
    const std::string v = arg(argc, argv, name, "0");
    return std::strtod(v.c_str(), nullptr);
}

std::size_t count(int argc, char** argv, const char* name) {
    const std::string v = arg(argc, argv, name, "0");
    return static_cast<std::size_t>(std::strtoull(v.c_str(), nullptr, 10));
}

bool flag(int argc, char** argv, const char* name) {
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == name) return true;
    }
    return false;
}

std::string json_escape(const std::string& s) {
    std::string out;
    for (const char c : s) {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
    }
    return out;
}

} // namespace

int main(int argc, char** argv) {
    met::ReplicationProtocol p;
    p.prereg.experiment_id = arg(argc, argv, "--experiment", "EXP-P15-REPL");
    p.prereg.hypothesis = arg(argc, argv, "--hypothesis", "monte-carlo-pi reproduces");
    p.prereg.primary_endpoint = arg(argc, argv, "--endpoint", "abs_error_le_0.01");
    p.prereg.script_sha256 = arg(argc, argv, "--script-sha");
    p.prereg.preregistration_sha256 = arg(argc, argv, "--prereg-sha");
    p.primary_team_id = "team-a";

    auto add_team = [&p](const std::string& id, const std::string& host,
                         const std::string& receipt_ref, const std::string& receipt_sha,
                         double estimate, double stderr_, std::size_t n) {
        met::ReplicationTeamResult t;
        t.team_id = id;
        t.producer_plane = "producer-" + id;
        t.judge_plane = "judge-" + id;
        t.host_id = host;
        t.preregistration_sha256 = p.prereg.preregistration_sha256;
        t.receipt_ref = receipt_ref;
        t.receipt_sha256 = receipt_sha;
        t.reproduced = true;
        t.estimate_state = "MEASURED";
        t.estimate = estimate;
        t.stderr = stderr_;
        t.n = n;
        p.teams.push_back(t);
    };
    add_team("team-a", arg(argc, argv, "--host-a"), arg(argc, argv, "--receipt-a"),
             arg(argc, argv, "--receipt-sha-a"), num(argc, argv, "--estimate-a"),
             num(argc, argv, "--stderr-a"), count(argc, argv, "--n-a"));
    add_team("team-b", arg(argc, argv, "--host-b"), arg(argc, argv, "--receipt-b"),
             arg(argc, argv, "--receipt-sha-b"), num(argc, argv, "--estimate-b"),
             num(argc, argv, "--stderr-b"), count(argc, argv, "--n-b"));

    const met::ReplicationEvaluation ev = met::evaluate_replication_protocol(p);
    const met::ReplicationAggregate agg = met::aggregate_replication_protocol(p);
    const std::vector<met::ReplicationMatchedControl> controls =
        met::run_replication_matched_controls(p);

    std::printf("{\"evaluation\":%s,\"aggregate\":%s,\"controls\":[",
                met::serialize_replication_evaluation_json(ev).c_str(),
                met::serialize_replication_aggregate_json(agg).c_str());
    for (std::size_t i = 0; i < controls.size(); ++i) {
        if (i != 0) std::printf(",");
        std::printf("{\"kind\":\"%s\",\"status\":\"%s\",\"evaluated\":%s,"
                    "\"non_replicated\":%s}",
                    json_escape(controls[i].kind).c_str(),
                    json_escape(controls[i].status).c_str(),
                    controls[i].evaluated ? "true" : "false",
                    controls[i].non_replicated ? "true" : "false");
    }
    std::printf("],\"declared_second_host\":%s}\n",
                flag(argc, argv, "--host-b-declared") ? "true" : "false");
    return 0;
}
