// Plan 38 replication probe: runs the production E-V probe from a persisted
// prereg.toml, persists its sealed validation receipt, and verifies that
// receipt from disk in a separate invocation.  It never decides that a
// replication succeeded: the replication protocol in
// include/cyber/replication_protocol.hpp does that, and a same-host pair is
// always NODATA:not-replicated.
//
// Usage:
//   plan38_probe --produce --experiment E-V1 --prereg FILE --workdir DIR
//                --team-id ID --host-id HOST
//   plan38_probe --verify --artifact FILE
//
// --produce writes:
//   DIR/validation_receipt.json   sealed cyber.experiment_validation.v1 receipt
//   DIR/artifact.json            the team artifact consumed by the driver
// --verify re-reads only persisted bytes, recomputes the receipt hashes and
// prints VERIFIED or a typed RED/NODATA reason.
#include "cyber/core.hpp"
#include "cyber/experiment_validation.hpp"
#include "cyber/json_lite.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

namespace val = cyber::validation;

std::string arg(int argc, char** argv, const char* name, const std::string& fallback = {}) {
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == name) return argv[i + 1];
    }
    return fallback;
}

bool flag(int argc, char** argv, const char* name) {
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == name) return true;
    }
    return false;
}

std::string json_escape(const std::string& in) {
    std::string out;
    for (const char c : in) {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
    }
    return out;
}

std::string read_file(const std::string& path, bool* ok) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (ok) *ok = false;
        return {};
    }
    std::string body((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    if (!in.eof() && in.fail()) {
        if (ok) *ok = false;
        return {};
    }
    if (ok) *ok = true;
    return body;
}

bool write_file(const std::string& path, const std::string& body) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(body.data(), static_cast<std::streamsize>(body.size()));
    return out.good();
}

int verify_artifact(const std::string& path) {
    const std::string body = read_file(path, nullptr);
    if (body.empty()) {
        std::printf("{\"state\":\"NODATA:artifact-unreadable\",\"path\":\"%s\"}\n",
                    json_escape(path).c_str());
        return 1;
    }
    const auto parsed = cyber::json::parse(body, 32);
    if (!parsed.ok) {
        std::printf("{\"state\":\"RED:artifact-json-parse-error\"}\n");
        return 1;
    }
    const auto& root = parsed.value;
    std::string experiment_id, prereg_digest, receipt_path, receipt_sha;
    if (!cyber::json::read_string(root, "experiment_id", &experiment_id) ||
        !cyber::json::read_string(root, "prereg_digest", &prereg_digest) ||
        !cyber::json::read_string(root, "validation_receipt_path", &receipt_path) ||
        !cyber::json::read_string(root, "validation_receipt_sha256", &receipt_sha)) {
        std::printf("{\"state\":\"NODATA:artifact-field-absent\"}\n");
        return 1;
    }
    const auto chk = val::verify_validation_receipt_file(
        std::filesystem::path(receipt_path).is_absolute()
            ? receipt_path
            : (std::filesystem::path(path).parent_path() / receipt_path).string());
    if (!chk.ok) {
        std::printf("{\"state\":\"RED:validation-receipt-invalid\",\"reason\":\"%s\"}\n",
                    json_escape(chk.reason).c_str());
        return 1;
    }
    if (chk.receipt.receipt_sha256 != receipt_sha) {
        std::printf("{\"state\":\"RED:receipt-sha-mismatch\"}\n");
        return 1;
    }
    if (chk.receipt.prereg_digest != prereg_digest) {
        std::printf("{\"state\":\"RED:prereg-digest-mismatch\"}\n");
        return 1;
    }
    if (chk.receipt.experiment_id != experiment_id) {
        std::printf("{\"state\":\"RED:experiment-id-mismatch\"}\n");
        return 1;
    }
    std::printf(
        "{\"state\":\"VERIFIED\",\"experiment_id\":\"%s\","
        "\"receipt_sha256\":\"%s\",\"artifact_sha256\":\"%s\","
        "\"proof_level\":\"RERUN_SAME_BINARY\"}\n",
        json_escape(experiment_id).c_str(), json_escape(receipt_sha).c_str(),
        json_escape(chk.artifact_sha256).c_str());
    return 0;
}

int produce(int argc, char** argv) {
    const std::string experiment = arg(argc, argv, "--experiment", "E-V1");
    const std::string prereg_path = arg(argc, argv, "--prereg");
    const std::string workdir = arg(argc, argv, "--workdir");
    const std::string team_id = arg(argc, argv, "--team-id");
    const std::string host_id = arg(argc, argv, "--host-id");
    if (prereg_path.empty() || workdir.empty() || team_id.empty() || host_id.empty()) {
        std::fprintf(stderr, "plan38_probe: --prereg --workdir --team-id --host-id required\n");
        return 2;
    }
    std::error_code ec;
    std::filesystem::create_directories(workdir, ec);
    if (ec) {
        std::printf("{\"state\":\"NODATA:workdir-create-failed\"}\n");
        return 1;
    }
    const auto prereg = val::load_prereg_file(prereg_path);
    if (!prereg.ok) {
        std::printf("{\"state\":\"%s\"}\n", json_escape(prereg.reason).c_str());
        return 1;
    }
    const std::string receipt_rel = "validation_receipt.json";
    const std::string receipt_path = workdir + "/" + receipt_rel;
    const auto run = val::run_validation_experiment(experiment, prereg.spec, receipt_rel);
    if (!run.ok) {
        std::printf("{\"state\":\"%s\"}\n", json_escape(run.reason).c_str());
        return 1;
    }
    const std::string receipt_json = val::serialize_validation_receipt_json(run.receipt);
    if (!write_file(receipt_path, receipt_json)) {
        std::printf("{\"state\":\"NODATA:receipt-write-failed\"}\n");
        return 1;
    }
    const std::string file_sha = cyber::core::sha256_hex(receipt_json);
    const val::PairedStats stats =
        val::paired_statistics(run.on_by_seed, run.off_by_seed);
    const double n = static_cast<double>(run.on_by_seed.size());
    const double stderr_est = stats.sd_delta / std::sqrt(n);
    std::ostringstream art;
    art << "{\"schema\":\"cyber.plan38.team_artifact.v1\""
        << ",\"team_id\":\"" << json_escape(team_id) << "\""
        << ",\"host_id\":\"" << json_escape(host_id) << "\""
        << ",\"worktree\":\"" << json_escape(workdir) << "\""
        << ",\"experiment_id\":\"" << json_escape(experiment) << "\""
        << ",\"prereg_digest\":\"" << json_escape(run.receipt.prereg_digest) << "\""
        << ",\"validation_receipt_path\":\"" << json_escape(receipt_rel) << "\""
        << ",\"validation_receipt_sha256\":\"" << json_escape(run.receipt.receipt_sha256)
        << "\""
        << ",\"validation_receipt_file_sha256\":\"" << file_sha << "\""
        << ",\"estimate\":" << (std::isfinite(stats.mean_delta) ? stats.mean_delta : 0.0)
        << ",\"stderr\":" << (std::isfinite(stderr_est) ? stderr_est : 0.0)
        << ",\"n\":" << run.on_by_seed.size()
        << ",\"ci_lo\":" << (std::isfinite(stats.ci_lo) ? stats.ci_lo : 0.0)
        << ",\"ci_hi\":" << (std::isfinite(stats.ci_hi) ? stats.ci_hi : 0.0)
        << ",\"p_value\":" << (std::isfinite(stats.p_value) ? stats.p_value : 1.0)
        << ",\"verdict\":\"" << json_escape(run.receipt.verdict) << "\""
        << ",\"label\":\"" << json_escape(run.receipt.label) << "\""
        << ",\"proof_level\":\"RERUN_SAME_BINARY_PENDING_VERIFY\""
        << "}";
    const std::string artifact_path = workdir + "/artifact.json";
    if (!write_file(artifact_path, art.str())) {
        std::printf("{\"state\":\"NODATA:artifact-write-failed\"}\n");
        return 1;
    }
    std::printf(
        "{\"state\":\"PRODUCED\",\"artifact\":\"%s\","
        "\"validation_receipt\":\"%s\",\"validation_receipt_sha256\":\"%s\","
        "\"validation_receipt_file_sha256\":\"%s\"}\n",
        json_escape(artifact_path).c_str(), json_escape(receipt_path).c_str(),
        json_escape(run.receipt.receipt_sha256).c_str(), file_sha.c_str());
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (flag(argc, argv, "--verify")) {
        return verify_artifact(arg(argc, argv, "--artifact"));
    }
    if (flag(argc, argv, "--produce")) return produce(argc, argv);
    std::fprintf(stderr,
                 "usage: plan38_probe --produce --experiment E-V1 --prereg FILE "
                 "--workdir DIR --team-id ID --host-id HOST\n"
                 "       plan38_probe --verify --artifact FILE\n");
    return 2;
}
