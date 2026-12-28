// Plan 38 canary probe harness used by the source-mutation campaign.
// Runs one real production canary gate and prints its structured decision.
// No mutation logic lives here: mutants are produced by editing a private
// copy of the production source and compiling that mutated translation unit
// (or header overlay) into this executable before the shared library.
#include "cyber/experiment_validation.hpp"

#include <iostream>
#include <string>

static std::string json_escape(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) out += ' ';
        else out.push_back(static_cast<char>(c));
    }
    return out;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: plan38_canary_harness <CW_38_XX>\n";
        return 2;
    }
    const auto d = cyber::validation::probe_canary_gate(argv[1]);
    std::cout << "{\"canary_id\":\"" << json_escape(std::string(argv[1])) << "\""
              << ",\"injection\":\"" << json_escape(d.injection) << "\""
              << ",\"expected_token\":\"" << json_escape(d.expected_token) << "\""
              << ",\"observed_token\":\"" << json_escape(d.observed_token) << "\""
              << ",\"tripped\":" << (d.tripped ? "true" : "false")
              << ",\"clean_control_token\":\"" << json_escape(d.clean_control_token) << "\""
              << ",\"clean_control_passed\":" << (d.clean_control_passed ? "true" : "false")
              << ",\"detail\":\"" << json_escape(d.detail) << "\"}\n";
    return 0;
}
