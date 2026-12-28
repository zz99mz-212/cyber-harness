#include "cyber/context_turn_os.hpp"
#include "cyber/core.hpp"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

int g_checks = 0;
int g_fails  = 0;

void check(bool cond, const char* msg, int line) {
    ++g_checks;
    if (!cond) {
        ++g_fails;
        std::fprintf(stderr, "FAIL [line %d]: %s\n", line, msg);
    }
}

#define CHECK(cond) check((cond), #cond, __LINE__)

void replace_once_or_fail(std::string& s,
                          const std::string& from,
                          const std::string& to,
                          const char* label) {
    const std::size_t pos = s.find(from);
    if (pos == std::string::npos) {
        ++g_fails;
        std::fprintf(stderr, "FAIL: tamper target not found for %s: %s\n", label, from.c_str());
        return;
    }
    s.replace(pos, from.size(), to);
}

char flip_hex_char(char c) {
    if (c == '0') return '1';
    if (c == 'a') return 'b';
    return '0';
}

void test_zone_a_immutability() {
    using cyber::ctx_os::ContextConfig;
    using cyber::ctx_os::ContextTurnOS;

    const std::string sys_prefix =
        "SYSTEM_LAWS_V1:\n"
        "1. Never drop or silently truncate evidence.\n"
        "2. Producer != judge.\n"
        "3. Preserve KV prefix byte-identically.\n";
    const std::string expected_sha = cyber::core::sha256_hex(sys_prefix);

    ContextTurnOS os(ContextConfig{.zone_c_char_budget = 512, .default_page_in_top_k = 4});
    std::string   err;
    CHECK(os.set_zone_a_prefix(sys_prefix, &err));
    CHECK(os.is_zone_a_sealed());
    CHECK(os.zone_a_sha256() == expected_sha);
    CHECK(os.kv_prefix_sha256() == expected_sha);

    /* Attempt mutation with different bytes -> must fail closed. */
    err.clear();
    CHECK(!os.set_zone_a_prefix(sys_prefix + "TAMPER", &err));
    CHECK(!err.empty());
    CHECK(os.zone_a_sha256() == expected_sha);
    CHECK(os.zone_a_prefix() == sys_prefix);

    /* Attempt re-seal with identical bytes -> must still fail closed. */
    err.clear();
    CHECK(!os.set_zone_a_prefix(sys_prefix, &err));
    CHECK(!err.empty());
    CHECK(os.zone_a_sha256() == expected_sha);

    /* Unsealed OS refuses sealing Zone A after turns exist. */
    ContextTurnOS unsealed;
    unsealed.append_turn("user", "first turn before prefix");
    err.clear();
    CHECK(!unsealed.set_zone_a_prefix("late prefix", &err));
    CHECK(!err.empty());
}

void test_200_turn_lossless_spill_retrieval_and_roundtrip() {
    using cyber::ctx_os::ArchivedTurn;
    using cyber::ctx_os::CompiledContextWindow;
    using cyber::ctx_os::ContextConfig;
    using cyber::ctx_os::ContextTurnOS;

    const std::string sys_prefix =
        "ZONE_A_CONTRACT: Deterministic C++23 engineering session. No silent drops.\n";
    const std::string expected_zone_a_sha = cyber::core::sha256_hex(sys_prefix);

    ContextTurnOS os(ContextConfig{.zone_c_char_budget = 600, .default_page_in_top_k = 4});
    std::string   err;
    CHECK(os.set_zone_a_prefix(sys_prefix, &err));

    /* Zone B: pinned invariants & falsified dead-ends. */
    CHECK(!os.add_zone_b_invariant("", false, &err));
    CHECK(os.add_zone_b_invariant("Invariant: WAL single-writer authority only", false, &err));
    CHECK(os.add_zone_b_invariant("Dead-end: lock-free ring polling starved timer wheel", true, &err));
    CHECK(os.add_zone_b_invariant("Invariant: sha256_hex seals every spilled Zone D turn", false, &err));
    CHECK(os.zone_b_entries().size() == 3);

    struct ExpectedTurn {
        uint64_t    id;
        std::string role;
        std::string content;
        std::string sha;
    };
    std::vector<ExpectedTurn> expected;
    expected.reserve(200);

    for (std::size_t i = 0; i < 200; ++i) {
        const std::string role = (i % 2 == 0) ? "user" : "assistant";
        std::string content;
        if (i == 3) {
            content = "Early anchor symbol kFluxAnchor_7741 defined inside "
                      "src/alpha/omega_kernel.cpp with strict invariant checks.";
        } else if (i == 7) {
            content = "Falsified dead-end DEAD_END_SYM_PHASELOCK_9932: oscillating "
                      "gain diverged after 14 steps; do not retry.";
        } else if (i == 12) {
            content = "Measured critical threshold=0.00018372 for stability band "
                      "with UTF-8 markers \xCE\xBB/\xCE\x94 and quotes \"abc\" \\path\tline\nnext.";
        } else if (i == 19) {
            content = std::string("Binary-safe turn with embedded NUL[") + '\0' +
                      "] marker_nul_5512 end.";
        } else {
            /* Include lexical distractors sharing common words without buried symbols. */
            content = "Turn " + std::to_string(i) +
                      ": kernel dead end threshold check value symbol anchor "
                      "iteration=" + std::to_string(i * 17 + 3) +
                      " payload=alpha_beta_gamma_delta_step_" + std::to_string(i);
        }

        const uint64_t id = os.append_turn(role, content);
        CHECK(id == static_cast<uint64_t>(i));
        expected.push_back(ExpectedTurn{id, role, content, cyber::core::sha256_hex(content)});

        std::string int_err;
        CHECK(os.verify_archive_integrity(&int_err));
        CHECK(int_err.empty());

        const CompiledContextWindow w = os.compile_window(4096);
        CHECK(w.integrity_ok);
        CHECK(w.zero_silent_drops);
        CHECK(w.kv_prefix_preserved);
        CHECK(w.zone_a_sha256 == expected_zone_a_sha);
        CHECK(w.combined_prompt.compare(0, sys_prefix.size(), sys_prefix) == 0);
        CHECK(w.active_turn_count + w.spilled_turn_count == i + 1);
        CHECK(w.total_turn_count == i + 1);
    }

    const std::size_t spilled = os.spilled_turn_count();
    const std::size_t active  = os.active_turn_count();
    CHECK(spilled > 170);
    CHECK(active > 0);
    CHECK(active + spilled == 200);

    /* Every single spilled turn 0..spilled-1 must round-trip byte-for-byte. */
    for (std::size_t id = 0; id < spilled; ++id) {
        ArchivedTurn rec;
        std::string  perr;
        CHECK(os.page_in_turn(static_cast<uint64_t>(id), &rec, &perr));
        CHECK(perr.empty());
        CHECK(rec.turn_id == expected[id].id);
        CHECK(rec.role == expected[id].role);
        CHECK(rec.content.size() == expected[id].content.size());
        CHECK(rec.content == expected[id].content);
        CHECK(rec.char_count == expected[id].content.size());
        CHECK(rec.token_estimate == cyber::ctx_os::estimate_tokens(expected[id].content.size()));
        CHECK(rec.content_sha256 == expected[id].sha);
        CHECK(rec.index_terms == cyber::ctx_os::extract_index_terms(expected[id].content));
    }

    /* Active turn and out-of-range turn must fail closed in page_in_turn. */
    {
        ArchivedTurn dummy;
        std::string  perr;
        CHECK(!os.page_in_turn(199, &dummy, &perr));
        CHECK(perr == "turn_is_active_in_zone_c");

        perr.clear();
        CHECK(!os.page_in_turn(999, &dummy, &perr));
        CHECK(perr == "turn_not_found");
    }

    /* Differential retrieval sensitivity against buried symbols/dead-ends. */
    const auto q1 = os.retrieve_spilled_turns("kFluxAnchor_7741 src/alpha/omega_kernel.cpp", 3);
    const auto q2 = os.retrieve_spilled_turns("DEAD_END_SYM_PHASELOCK_9932", 3);
    const auto q3 = os.retrieve_spilled_turns("0.00018372", 3);
    const auto q4 = os.retrieve_spilled_turns("marker_nul_5512", 3);
    const auto q_partial = os.retrieve_spilled_turns("omega_kernel", 3);
    const auto q_none = os.retrieve_spilled_turns("qqq_xqz_wvn_987654", 3);
    CHECK(!q1.empty() && q1[0] == 3);
    CHECK(!q2.empty() && q2[0] == 7);
    CHECK(!q3.empty() && q3[0] == 12);
    CHECK(!q4.empty() && q4[0] == 19);
    CHECK(!q_partial.empty() && q_partial[0] == 3);
    CHECK(q_none.empty());

    /* Differential compile_window output moves with query while Zone A stays fixed. */
    const CompiledContextWindow w0 = os.compile_window(8192, "");
    const CompiledContextWindow w1 = os.compile_window(8192, "kFluxAnchor_7741");
    const CompiledContextWindow w2 = os.compile_window(8192, "DEAD_END_SYM_PHASELOCK_9932");

    CHECK(w0.paged_in_turn_ids.empty());
    CHECK(w0.paged_in_zone_d.empty());
    CHECK(!w1.paged_in_turn_ids.empty() && w1.paged_in_turn_ids[0] == 3);
    CHECK(!w2.paged_in_turn_ids.empty() && w2.paged_in_turn_ids[0] == 7);
    CHECK(w1.paged_in_zone_d.find(expected[3].content) != std::string::npos);
    CHECK(w2.paged_in_zone_d.find(expected[7].content) != std::string::npos);
    CHECK(w1.paged_in_zone_d != w2.paged_in_zone_d);
    CHECK(w0.zone_a_sha256 == expected_zone_a_sha);
    CHECK(w1.zone_a_sha256 == expected_zone_a_sha);
    CHECK(w2.zone_a_sha256 == expected_zone_a_sha);
    CHECK(w0.zone_b.find("WAL single-writer authority only") != std::string::npos);
    CHECK(w0.zone_b.find("DEAD_END") != std::string::npos);
    CHECK(w0.zone_b.find("lock-free ring polling starved timer wheel") != std::string::npos);
    CHECK(w1.kv_prefix_preserved && w2.kv_prefix_preserved);
    CHECK(w1.zero_silent_drops && w2.zero_silent_drops);

    /* Tight compile_window never truncates Zone A and never drops turns. */
    const CompiledContextWindow wt = os.compile_window(sys_prefix.size() + 10, "kFluxAnchor_7741");
    CHECK(wt.kv_prefix_preserved);
    CHECK(wt.zero_silent_drops);
    CHECK(wt.integrity_ok);
    CHECK(wt.budget_exceeded);
    CHECK(wt.zone_a == sys_prefix);
    CHECK(wt.combined_prompt.compare(0, sys_prefix.size(), sys_prefix) == 0);

    const CompiledContextWindow wzero = os.compile_window(0, "kFluxAnchor_7741");
    CHECK(wzero.kv_prefix_preserved);
    CHECK(wzero.zero_silent_drops);
    CHECK(wzero.budget_exceeded);
    CHECK(wzero.zone_a == sys_prefix);

    /* Destroyed-object JSON round-trip equivalence. */
    const std::string json_snapshot = os.export_state_json();
    CHECK(!json_snapshot.empty());
    {
        ContextTurnOS restored;
        std::string   ierr;
        CHECK(restored.import_state_json(json_snapshot, &ierr));
        CHECK(ierr.empty());
        CHECK(restored.verify_archive_integrity(&ierr));
        CHECK(restored.export_state_json() == json_snapshot);
        CHECK(restored.zone_a_sha256() == expected_zone_a_sha);
        CHECK(restored.active_turn_count() == active);
        CHECK(restored.spilled_turn_count() == spilled);
        CHECK(restored.total_turn_count() == 200);

        for (std::size_t id = 0; id < spilled; ++id) {
            ArchivedTurn rec;
            std::string  perr;
            CHECK(restored.page_in_turn(static_cast<uint64_t>(id), &rec, &perr));
            CHECK(rec.content == expected[id].content);
            CHECK(rec.content_sha256 == expected[id].sha);
        }

        const CompiledContextWindow rw1 = restored.compile_window(8192, "kFluxAnchor_7741");
        CHECK(rw1.combined_prompt == w1.combined_prompt);
        CHECK(rw1.paged_in_turn_ids == w1.paged_in_turn_ids);
    }

    /* Hostile single-field tamper rejection suite. */
    auto expect_reject = [&](const std::string& tampered, const char* reason_label) {
        ContextTurnOS target(ContextConfig{.zone_c_char_budget = 1024, .default_page_in_top_k = 2});
        CHECK(target.set_zone_a_prefix("EXISTING_PREFIX", nullptr));
        target.append_turn("user", "keep_me_intact");
        const std::string before = target.export_state_json();

        std::string ierr;
        const bool ok = target.import_state_json(tampered, &ierr);
        if (ok || ierr.empty()) {
            std::fprintf(stderr, "FAIL: tamper case not rejected: %s (ok=%d err='%s')\n",
                         reason_label, ok ? 1 : 0, ierr.c_str());
        }
        CHECK(!ok);
        CHECK(!ierr.empty());
        /* Failed import must leave existing state untouched. */
        CHECK(target.export_state_json() == before);
    };

    /* 1. Single byte flip in zone_a */
    {
        std::string t = json_snapshot;
        replace_once_or_fail(t, "ZONE_A_CONTRACT", "ZONE_B_CONTRACT", "zone_a_byte");
        expect_reject(t, "zone_a_byte");
    }
    /* 2. Single hex char flip in zone_a_sha256 */
    {
        std::string t = json_snapshot;
        std::string flipped = expected_zone_a_sha;
        flipped[0] = flip_hex_char(flipped[0]);
        replace_once_or_fail(t, "\"zone_a_sha256\":\"" + expected_zone_a_sha + "\"",
                             "\"zone_a_sha256\":\"" + flipped + "\"", "zone_a_sha");
        expect_reject(t, "zone_a_sha");
    }
    /* 3. Single byte flip in zone_b[0].text */
    {
        std::string t = json_snapshot;
        replace_once_or_fail(t, "WAL single-writer", "WAL double-writer", "zone_b_text");
        expect_reject(t, "zone_b_text");
    }
    /* 4. Single hex char flip in zone_b[0].content_sha256 */
    {
        std::string t = json_snapshot;
        const std::string bsha = os.zone_b_entries()[0].content_sha256;
        std::string flipped = bsha;
        flipped[0] = flip_hex_char(flipped[0]);
        replace_once_or_fail(t, bsha, flipped, "zone_b_sha");
        expect_reject(t, "zone_b_sha");
    }
    /* 5. Flip zone_b[0].is_dead_end */
    {
        std::string t = json_snapshot;
        replace_once_or_fail(t, "\"entry_id\":0,\"is_dead_end\":false",
                             "\"entry_id\":0,\"is_dead_end\":true", "zone_b_dead_end_flip");
        expect_reject(t, "zone_b_dead_end_flip");
    }
    /* 6. Single byte flip in zone_d turn 3 content */
    {
        std::string t = json_snapshot;
        replace_once_or_fail(t, "kFluxAnchor_7741", "kFluxAnchor_7742", "zone_d_content");
        expect_reject(t, "zone_d_content");
    }
    /* 7. Single hex char flip in zone_d turn 3 content_sha256 */
    {
        std::string t = json_snapshot;
        std::string flipped = expected[3].sha;
        flipped[5] = flip_hex_char(flipped[5]);
        replace_once_or_fail(t, expected[3].sha, flipped, "zone_d_sha");
        expect_reject(t, "zone_d_sha");
    }
    /* 8. Tamper char_count of turn 3 */
    {
        std::string t = json_snapshot;
        const std::size_t cc = expected[3].content.size();
        replace_once_or_fail(t, "\"char_count\":" + std::to_string(cc),
                             "\"char_count\":" + std::to_string(cc + 1), "zone_d_char_count");
        expect_reject(t, "zone_d_char_count");
    }
    /* 9. Tamper token_estimate of turn 3 */
    {
        std::string t = json_snapshot;
        const std::size_t te = cyber::ctx_os::estimate_tokens(expected[3].content.size());
        replace_once_or_fail(t, "\"token_estimate\":" + std::to_string(te),
                             "\"token_estimate\":" + std::to_string(te + 1), "zone_d_tok_est");
        expect_reject(t, "zone_d_tok_est");
    }
    /* 10. Tamper index_terms */
    {
        std::string t = json_snapshot;
        replace_once_or_fail(t, "\"kfluxanchor_7741\"", "\"kfluxanchor_9999\"", "zone_d_index_term");
        expect_reject(t, "zone_d_index_term");
    }
    /* 11. Tamper role */
    {
        std::string t = json_snapshot;
        replace_once_or_fail(t, "\"turn_id\":0,\"role\":\"user\"",
                             "\"turn_id\":0,\"role\":\"system\"", "zone_d_role");
        expect_reject(t, "zone_d_role");
    }
    /* 12. Tamper zone_c_char_budget */
    {
        std::string t = json_snapshot;
        replace_once_or_fail(t, "\"zone_c_char_budget\":600",
                             "\"zone_c_char_budget\":601", "budget_tamper");
        expect_reject(t, "budget_tamper");
    }
    /* 13. Tamper total_turn_count */
    {
        std::string t = json_snapshot;
        replace_once_or_fail(t, "\"total_turn_count\":200",
                             "\"total_turn_count\":199", "total_count_tamper");
        expect_reject(t, "total_count_tamper");
    }
    /* 14. Inject unknown extra field in root */
    {
        std::string t = json_snapshot;
        replace_once_or_fail(t, "{\"schema_version\":1,",
                             "{\"schema_version\":1,\"rogue_field\":42,", "unknown_field");
        expect_reject(t, "unknown_field");
    }
    /* 15. Flip state_sha256 */
    {
        std::string t = json_snapshot;
        const std::size_t key_pos = t.rfind("\"state_sha256\":\"");
        CHECK(key_pos != std::string::npos);
        if (key_pos != std::string::npos) {
            const std::size_t val_pos = key_pos + std::string("\"state_sha256\":\"").size();
            t[val_pos] = flip_hex_char(t[val_pos]);
        }
        expect_reject(t, "state_sha256_flip");
    }
    /* 16. Truncated JSON */
    {
        expect_reject(json_snapshot.substr(0, json_snapshot.size() / 2), "truncated_json");
    }
    /* 17. Drop turn 0 entirely while decrementing nothing */
    {
        std::string t = json_snapshot;
        const std::size_t zd_pos = t.find("\"zone_d\":[{");
        const std::size_t t1_pos = t.find(",{\"turn_id\":1,", zd_pos);
        CHECK(zd_pos != std::string::npos && t1_pos != std::string::npos);
        if (zd_pos != std::string::npos && t1_pos != std::string::npos) {
            t.erase(zd_pos + std::string("\"zone_d\":[").size(),
                    t1_pos - (zd_pos + std::string("\"zone_d\":[").size()) + 1);
        }
        expect_reject(t, "dropped_turn_0");
    }
}

void test_tie_breaking_and_zero_budget() {
    using cyber::ctx_os::ArchivedTurn;
    using cyber::ctx_os::ContextConfig;
    using cyber::ctx_os::ContextTurnOS;

    ContextTurnOS os(ContextConfig{.zone_c_char_budget = 0, .default_page_in_top_k = 3});
    CHECK(os.set_zone_a_prefix("ZERO_BUDGET_PREFIX", nullptr));

    for (std::size_t i = 0; i < 5; ++i) {
        os.append_turn("user", "identical_symbol_tiebreak");
    }
    CHECK(os.active_turn_count() == 0);
    CHECK(os.spilled_turn_count() == 5);
    CHECK(os.verify_archive_integrity(nullptr));

    /* All 5 turns tie identically; stable tie-breaking returns turn_id ASC. */
    const auto ranked = os.retrieve_spilled_turns("identical_symbol_tiebreak", 3);
    CHECK(ranked.size() == 3);
    CHECK(ranked[0] == 0 && ranked[1] == 1 && ranked[2] == 2);

    for (uint64_t id = 0; id < 5; ++id) {
        ArchivedTurn rec;
        CHECK(os.page_in_turn(id, &rec, nullptr));
        CHECK(rec.content == "identical_symbol_tiebreak");
    }
}

} // namespace

int main() {
    test_zone_a_immutability();
    test_200_turn_lossless_spill_retrieval_and_roundtrip();
    test_tie_breaking_and_zero_budget();

    std::printf("test_context_turn_os: checks=%d fails=%d\n", g_checks, g_fails);
    return (g_fails == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
