// Plan 38 replication driver: turns two verified Plan 38 team artifacts into
// the evaluated replication protocol (Plan 38 section 4, reusing the Plan 15
// protocol in include/cyber/replication_protocol.hpp).  It never invents a
// team, a host or a reproduction: every field comes from an artifact that the
// wrapper verified in a fresh process, and `reproduced` is passed explicitly.
//
// Output: one JSON object on stdout
//   {"evaluation": <cyber.replication_protocol.v1 evaluation>,
//    "aggregate": <aggregate with the between-team variance term>,
//    "controls": [{"kind":...,"status":...,"evaluated":...,"non_replicated":...}]}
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
    p.prereg.experiment_id = arg(argc, argv, "--experiment", "E-V1");
    p.prereg.hypothesis = arg(argc, argv, "--hypothesis", "Plan 38 probe reproduces");
    p.prereg.primary_endpoint = arg(argc, argv, "--endpoint", "paired_delta_ci");
    p.prereg.script_sha256 = arg(argc, argv, "--script-sha");
    p.prereg.preregistration_sha256 = arg(argc, argv, "--prereg-sha");
    p.primary_team_id = arg(argc, argv, "--team-a");

    auto add_team = [&p, argc, argv](const char* suffix) {
        const std::string sfx(suffix);
        met::ReplicationTeamResult t;
        t.team_id = arg(argc, argv, ("--team-" + sfx).c_str());
        t.producer_plane = "producer-" + t.team_id;
        t.judge_plane = "judge-" + t.team_id;
        t.host_id = arg(argc, argv, ("--host-" + sfx).c_str());
        t.preregistration_sha256 = p.prereg.preregistration_sha256;
        t.receipt_ref = arg(argc, argv, ("--receipt-" + sfx).c_str());
        t.receipt_sha256 = arg(argc, argv, ("--receipt-sha-" + sfx).c_str());
        t.reproduced = flag(argc, argv, ("--reproduced-" + sfx).c_str());
        t.estimate_state = "MEASURED";
        t.estimate = num(argc, argv, ("--estimate-" + sfx).c_str());
        t.stderr = num(argc, argv, ("--stderr-" + sfx).c_str());
        t.n = count(argc, argv, ("--n-" + sfx).c_str());
        if (t.n == 0 || !(t.stderr >= 0.0)) t.estimate_state = "NODATA:unmeasured";
        p.teams.push_back(std::move(t));
    };
    add_team("a");
    add_team("b");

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
    std::printf("]}\n");
    return 0;
}
