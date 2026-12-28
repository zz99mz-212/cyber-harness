// SPDX-License-Identifier: MIT
// N2 R&D driver: renders the existing harness full_weight_mobilizer prompt
// blocks for the fixed live-row prompts. Read-only use of existing API.
#include "cyber/full_weight_mobilizer.hpp"

#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::string json_escape(const std::string & s) {
    std::string out;
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char b[8];
                    std::snprintf(b, sizeof(b), "\\u%04x", c);
                    out += b;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string q(const std::string & s) { return "\"" + json_escape(s) + "\""; }

} // namespace

int main() {
    struct Prompt {
        std::string id;
        std::string query;
        std::vector<std::string> facts;
    };
    const std::vector<Prompt> prompts = {
            {"live_single_hop",
             "What is r0(E01)? Answer with the entity id only.",
             {"r0(E01)=E17"}},
            {"live_multi_hop_2",
             "What is r1(r0(E01))? Answer with the entity id only.",
             {"r0(E01)=E17", "r1(E17)=E05"}},
            {"live_multi_hop_3",
             "What is r4(r2(r0(E03)))? Answer with the entity id only.",
             {"r0(E03)=E22", "r2(E22)=E41", "r4(E41)=E08"}},
            {"live_reversal_2",
             "Which start entity s satisfies r5(r3(s))=E27? Answer with the entity id only.",
             {"r3(E12)=E55", "r5(E55)=E27"}},
    };
    std::cout << "{\"prompts\":[";
    for (size_t i = 0; i < prompts.size(); ++i) {
        if (i) std::cout << ",";
        const Prompt & p = prompts[i];
        cyber::mobilize::MobilizationRequest req;
        req.query = p.query;
        req.session_nonce = "n2-fixed-nonce";
        req.complexity.hop_count = 3;
        req.complexity.context_tokens = 64;
        for (size_t j = 0; j < p.facts.size(); ++j) {
            cyber::mobilize::GroundedFact f;
            f.id = "fact-" + std::to_string(j);
            f.content = p.facts[j];
            f.provenance = "fixed_synthetic_live_row";
            f.verified = true;
            req.grounded_facts.push_back(f);
        }
        const auto plan = cyber::mobilize::build_mobilization_plan(req);
        std::cout << "{\"id\":" << q(p.id)
                  << ",\"query\":" << q(p.query)
                  << ",\"facts\":[";
        for (size_t j = 0; j < p.facts.size(); ++j) {
            if (j) std::cout << ",";
            std::cout << q(p.facts[j]);
        }
        std::cout << "],\"rendered_block\":" << q(plan.rendered_block)
                  << ",\"plan_sha256\":" << q(plan.plan_sha256)
                  << ",\"recommended_n_loops\":" << plan.loop_budget.recommended_n_loops
                  << ",\"loop_budget_mode\":" << plan.loop_budget.mode
                  << ",\"loop_budget_valid\":" << (plan.loop_budget.valid ? "true" : "false")
                  << "}";
    }
    std::cout << "]}\n";
    return 0;
}
