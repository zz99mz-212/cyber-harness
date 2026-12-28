/*
 * Coverage + honesty validator for the Plans 00-11 cut-wire registry
 * (src/metrology/contract_registry_plans_00_11.inc).
 *
 * The registry is additive: it must not change the Plan 30+31 (90), Plans
 * 32-39 (126) or Plan 44 (11) counts, and it must never claim a probe that is
 * not armed.  This test checks the registration itself, not the frontier
 * engines:
 *
 *   - every distinct non-numeric CW_* token named by plans 01..11 has a
 *     registry row (numeric ids resolve through their own table; the only
 *     explicit foreign exception is the not-yet-registered Plan 40 family,
 *     declared as typed NODATA and asserted to still be absent);
 *   - ids are unique, non-numeric, and resolve through find_cutwire() to the
 *     row's own plan (so no other table shadows them);
 *   - every owner_file exists on disk;
 *   - a RUNNABLE row names a ./build/<runner> whose test source or binary
 *     exists - a RUNNABLE row with no runner path is a RED;
 *   - a DECLARED row types the absence ("DECLARED" or NODATA:...), it never
 *     dresses up as an armed probe;
 *   - alias_of resolves to a registered wire (this table, another table, or a
 *     numeric id);
 *   - the plan corpus is parsed deterministically (same token set twice).
 *
 * Non-vacuity is proven at the end: scratch copies of the table with a
 * duplicated id, a numeric id, an unarmed RUNNABLE probe, an empty red token,
 * an unresolved alias and an out-of-range plane are each rejected.
 *
 * Build (from the repository root; the test is not yet in TEST_BINS):
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra \
 *       -Werror -Iinclude -Itests \
 *       tests/test_cutwire_plan_coverage.cpp src/metrology/contract_registry.cpp \
 *       src/core/core.cpp -o <scratch>/test_cutwire_plan_coverage
 */

#include "../src/metrology/contract_registry_plans_00_11.inc"

#include "cyber/contracts.hpp"
#include "harness_root.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace fs = std::filesystem;

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const std::string& detail = {}) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s\n", name);
    } else {
        ++g_fail;
        if (detail.empty()) {
            std::printf("[FAIL] %s\n", name);
        } else {
            std::printf("[FAIL] %s (%s)\n", name, detail.c_str());
        }
    }
}

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
}

bool path_exists(const fs::path& path) {
    std::error_code ec;
    const bool exists = fs::exists(path, ec);
    return exists && !ec;
}

bool read_text_file(const fs::path& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

/* CW_<2 digits>_<2 digits>: owned by the Plan 30/31/32-39/44 tables. */
bool is_numeric_id(std::string_view id) {
    if (id.size() != 8 || !starts_with(id, "CW_")) return false;
    return id[2] == '_' && id[5] == '_' && id[3] >= '0' && id[3] <= '9' &&
           id[4] >= '0' && id[4] <= '9' && id[6] >= '0' && id[6] <= '9' &&
           id[7] >= '0' && id[7] <= '9';
}

bool is_valid_plane(std::string_view plane) {
    if (plane.size() < 2 || plane[0] != 'L' || plane.size() > 3) return false;
    int value = 0;
    for (std::size_t i = 1; i < plane.size(); ++i) {
        if (plane[i] < '0' || plane[i] > '9') return false;
        value = value * 10 + (plane[i] - '0');
    }
    return value <= 10;
}

bool is_valid_token(std::string_view token) {
    return starts_with(token, "NEGATIVE-CONTROL:") || starts_with(token, "RED:") ||
           starts_with(token, "NODATA:") || starts_with(token, "REFUSE:") ||
           starts_with(token, "BLOCK:") || starts_with(token, "FAIL:");
}

/* Every distinct CW_* token in one document, in file order. */
std::vector<std::string> cw_tokens(std::string_view text) {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while ((pos = text.find("CW_", pos)) != std::string_view::npos) {
        std::size_t end = pos + 3;
        while (end < text.size()) {
            const char ch = text[end];
            const bool id_char = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                                 (ch >= '0' && ch <= '9') || ch == '_';
            if (!id_char) break;
            ++end;
        }
        out.emplace_back(text.substr(pos, end - pos));
        pos = end;
    }
    return out;
}

/* Family prefixes (`CW_A01_`) and bare plan prefixes (`CW_32`) are prose
 * wildcards, not ids: a token that ends in '_' or is exactly CW_<2 digits>. */
bool is_family_fragment(std::string_view token) {
    if (token.empty() || token.back() == '_') return true;
    return token.size() == 5 && token[2] == '_' && token[3] >= '0' && token[3] <= '9' &&
           token[4] >= '0' && token[4] <= '9';
}

/* Referenced by plans but not reachable through find_cutwire(): currently
 * empty because Plan 40 rows (CW_40_*) are reconciled and resolved by
 * find_cutwire()/verify_cutwires_p32_39().  Any future genuinely foreign
 * declaration must be listed here with a typed reason and asserted to stay
 * unreachable, so it is never silently dropped. */
struct ForeignDecl {
    std::string_view id;
    std::string_view reason;
};

constexpr std::array<ForeignDecl, 0> kForeignNodata = {{}};

const ForeignDecl* find_foreign(std::string_view id) {
    for (const auto& decl : kForeignNodata) {
        if (decl.id == id) return &decl;
    }
    return nullptr;
}

/* The runner named by a probe ("./build/<name>"), or "" when none is named. */
std::string probe_runner(std::string_view probe) {
    constexpr std::string_view marker = "build/";
    const std::size_t at = probe.find(marker);
    if (at == std::string_view::npos) return {};
    std::size_t end = at + marker.size();
    while (end < probe.size()) {
        const char ch = probe[end];
        const bool name_char = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                               (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
        if (!name_char) break;
        ++end;
    }
    return std::string(probe.substr(at + marker.size(), end - at - marker.size()));
}

/* Same structural rules as verify_cutwires_plan00_11(), over any table so a
 * mutated scratch copy can prove each rule is not vacuous. */
std::vector<std::string> validate_rows(std::span<const CutwireEntryP00_11> rows,
                                       const fs::path& root) {
    std::vector<std::string> violations;
    std::vector<std::string_view> seen;
    for (const auto& e : rows) {
        const std::string_view id = e.id != nullptr ? e.id : "";
        const std::string_view plane = e.owner_plane != nullptr ? e.owner_plane : "";
        const std::string_view owner = e.owner_file != nullptr ? e.owner_file : "";
        const std::string_view probe = e.canonical_probe != nullptr ? e.canonical_probe : "";
        const std::string_view status = e.probe_status != nullptr ? e.probe_status : "";
        const std::string_view token = e.red_token != nullptr ? e.red_token : "";
        const std::string_view alias = e.alias_of != nullptr ? e.alias_of : "";

        if (!starts_with(id, "CW_") || id.size() < 4) {
            violations.push_back("invalid-id:" + std::string(id));
        } else if (is_numeric_id(id)) {
            violations.push_back("numeric-id:" + std::string(id));
        } else if (std::find(seen.begin(), seen.end(), id) != seen.end()) {
            violations.push_back("duplicate-id:" + std::string(id));
        }
        seen.push_back(id);

        if (e.plan == nullptr || *e.plan == '\0') violations.push_back("empty-plan:" + std::string(id));
        if (!is_valid_plane(plane)) violations.push_back("invalid-plane:" + std::string(id));
        if (owner.empty()) violations.push_back("empty-owner:" + std::string(id));
        else if (!path_exists(root / owner)) {
            violations.push_back("owner-missing:" + std::string(owner));
        }
        if (!is_valid_token(token)) violations.push_back("invalid-token:" + std::string(id));
        if (probe.empty()) violations.push_back("empty-probe:" + std::string(id));
        if (status != "RUNNABLE" && status != "DECLARED") {
            violations.push_back("untyped-status:" + std::string(id) + ":" + std::string(status));
        }
        if (status == "RUNNABLE") {
            const std::string runner = probe_runner(probe);
            if (runner.empty()) {
                violations.push_back("runnable-without-runner:" + std::string(id));
            } else if (!path_exists(root / "tests" / (runner + ".cpp")) &&
                       !path_exists(root / "build" / runner)) {
                violations.push_back("runnable-runner-missing:" + std::string(id) + ":" + runner);
            }
        }
        if (status == "DECLARED" && !starts_with(probe, "NODATA:") && probe != "DECLARED") {
            violations.push_back("declared-probe-not-typed:" + std::string(id) + ":" +
                                 std::string(probe));
        }
        if (!alias.empty()) {
            const bool in_table =
                std::any_of(rows.begin(), rows.end(), [&](const CutwireEntryP00_11& other) {
                    return other.id != nullptr && alias == other.id;
                });
            if (!in_table && !cyber::metrology::find_cutwire(alias).has_value() &&
                !is_numeric_id(alias)) {
                violations.push_back("alias-unresolved:" + std::string(id) + ":" +
                                     std::string(alias));
            }
        }
    }
    return violations;
}

bool has_violation(const std::vector<std::string>& violations, std::string_view needle) {
    for (const auto& v : violations) {
        if (v.find(needle) != std::string::npos) return true;
    }
    return false;
}

} // namespace

int main(int argc, char** argv) {
    const fs::path root = argc > 1 ? fs::path(argv[1]) : fs::path(test_support::harness_root());
    std::printf("root: %s\n", root.string().c_str());

    namespace cm = cyber::metrology;

    /* --- 1. additive: existing counts are untouched ---------------------- */
    check(cm::kTotalCutwireCount == 90, "plan30_31_total_is_still_90",
          std::to_string(cm::kTotalCutwireCount));
    check(cm::count_cutwires_p32_39() == 126, "plan32_39_count_is_still_126");
    check(cm::count_cutwires_p44() == 11, "plan44_count_is_still_11");
    check(cm::count_cutwires_plan00_11() == std::size(kPlan00_11Cutwires),
          "p00_11_count_matches_table",
          std::to_string(cm::count_cutwires_plan00_11()) + " vs " +
              std::to_string(std::size(kPlan00_11Cutwires)));
    check(cm::list_cutwires_plan00_11().size() == cm::count_cutwires_plan00_11(),
          "p00_11_list_matches_count");

    /* --- 2. the table is structurally honest ----------------------------- */
    {
        const std::vector<std::string> violations =
            validate_rows(kPlan00_11Cutwires, root);
        for (const auto& v : violations) std::printf("  VIOLATION %s\n", v.c_str());
        check(violations.empty(), "p00_11_table_has_no_structural_violation",
              std::to_string(violations.size()) + " violation(s)");
    }

    /* --- 3. every id resolves through find_cutwire() to its own plan ----- */
    {
        bool all_resolve = true;
        bool plan_matches = true;
        std::string first_bad;
        for (const auto& e : kPlan00_11Cutwires) {
            const auto found = cm::find_cutwire(e.id);
            if (!found.has_value()) {
                all_resolve = false;
                if (first_bad.empty()) first_bad = e.id;
                continue;
            }
            if (found->plan != e.plan) {
                plan_matches = false;
                if (first_bad.empty()) first_bad = std::string(e.id) + ":" + found->plan;
            }
        }
        check(all_resolve, "every_p00_11_id_resolves", first_bad);
        check(plan_matches, "every_p00_11_id_resolves_to_its_own_plan", first_bad);
        check(!cm::find_cutwire("CW_NOT_A_REAL_WIRE").has_value(),
              "unknown_id_is_absent");
    }

    /* --- 4. every CW_* token in plans 01..11 is registered or typed ------ */
    {
        std::vector<std::string> plan_files;
        std::error_code ec;
        for (fs::directory_iterator it(root / "plans" / "plans", ec), end; !ec && it != end;
             it.increment(ec)) {
            if (it->path().extension() != ".md") continue;
            const std::string name = it->path().filename().string();
            if (name.size() < 6) continue;
            const std::string prefix = name.substr(0, 2);
            if (prefix >= "01" && prefix <= "11") plan_files.push_back(it->path().string());
        }
        std::sort(plan_files.begin(), plan_files.end());
        check(plan_files.size() == 11, "plans_01_to_11_found",
              std::to_string(plan_files.size()));

        std::set<std::string> tokens;
        std::set<std::string> second_pass;
        for (const auto& file : plan_files) {
            std::string text;
            if (!read_text_file(file, text)) continue;
            for (auto& token : cw_tokens(text)) tokens.insert(std::move(token));
            for (auto& token : cw_tokens(text)) second_pass.insert(std::move(token));
        }
        check(tokens == second_pass, "plan_parse_is_deterministic",
              std::to_string(tokens.size()) + " vs " + std::to_string(second_pass.size()));

        std::size_t numeric = 0;
        std::size_t local = 0;
        std::size_t foreign = 0;
        std::size_t fragments = 0;
        std::size_t unresolved = 0;
        std::size_t stale_foreign = 0;
        std::string first_unresolved;
        for (const auto& token : tokens) {
            if (is_family_fragment(token)) {
                ++fragments;
                continue;
            }
            if (is_numeric_id(token)) {
                ++numeric;
                if (cm::find_cutwire(token).has_value()) continue;
                const ForeignDecl* decl = find_foreign(token);
                if (decl == nullptr) {
                    ++unresolved;
                    if (first_unresolved.empty()) first_unresolved = token;
                } else {
                    ++foreign;
                }
                continue;
            }
            ++local;
            if (!cm::find_cutwire(token).has_value()) {
                ++unresolved;
                if (first_unresolved.empty()) first_unresolved = token;
            }
        }
        /* A declared foreign absence must still be true, or it is stale. */
        for (const auto& decl : kForeignNodata) {
            if (cm::find_cutwire(decl.id).has_value()) ++stale_foreign;
        }
        std::printf(
            "plan tokens: total=%zu numeric=%zu local=%zu foreign_nodata=%zu "
            "fragments=%zu unresolved=%zu stale_foreign=%zu\n",
            tokens.size(), numeric, local, foreign, fragments, unresolved, stale_foreign);
        check(!tokens.empty(), "plan_corpus_is_not_empty");
        check(local > 0, "plan_corpus_has_local_tokens", std::to_string(local));
        check(unresolved == 0, "every_plan_cw_token_is_registered_or_typed_nodata",
              std::to_string(unresolved) + " unresolved, first: " + first_unresolved);
        check(stale_foreign == 0, "no_stale_foreign_nodata_declaration",
              std::to_string(stale_foreign));
    }

    /* --- 5. the live verifier never reports green with DECLARED rows ----- */
    {
        const cm::ContractRegistryReport report = cm::verify_cutwires_plan00_11();
        std::printf("verify total=%zu passed=%zu present=%zu runnable=%zu nodata=%zu red=%zu "
                    "ok=%d\n",
                    report.total, report.passed, report.present, report.runnable,
                    report.nodata, report.red, report.ok() ? 1 : 0);
        check(report.total == cm::count_cutwires_plan00_11(), "verify_covers_the_table");
        check(report.red == 0, "verify_has_no_red", std::to_string(report.red));
        check(report.nodata > 0 && !report.ok(),
              "verify_is_not_green_while_rows_are_declared",
              std::to_string(report.nodata) + " nodata");
        check(report.present + report.nodata + report.red + report.runnable == report.total,
              "every_row_is_accounted");
    }

    /* --- 6. non-vacuity: each mutation of a scratch copy is rejected ----- */
    {
        const std::vector<CutwireEntryP00_11> base(
            std::begin(kPlan00_11Cutwires), std::end(kPlan00_11Cutwires));

        {
            std::vector<CutwireEntryP00_11> scratch = base;
            scratch[5].id = scratch[2].id;
            check(has_violation(validate_rows(scratch, root), "duplicate-id"),
                  "nonvacuity_duplicate_id_rejected");
        }
        {
            std::vector<CutwireEntryP00_11> scratch = base;
            scratch[0].id = "CW_30_01";
            check(has_violation(validate_rows(scratch, root), "numeric-id"),
                  "nonvacuity_numeric_id_rejected");
        }
        {
            std::vector<CutwireEntryP00_11> scratch = base;
            scratch[1].canonical_probe = "./build/test_no_such_binary_xyz";
            scratch[1].probe_status = "RUNNABLE";
            check(has_violation(validate_rows(scratch, root), "runnable-runner-missing"),
                  "nonvacuity_unarmed_runnable_rejected");
        }
        {
            std::vector<CutwireEntryP00_11> scratch = base;
            scratch[2].red_token = "";
            check(has_violation(validate_rows(scratch, root), "invalid-token"),
                  "nonvacuity_empty_red_token_rejected");
        }
        {
            std::vector<CutwireEntryP00_11> scratch = base;
            scratch[3].alias_of = "CW_NOT_A_REAL_WIRE";
            check(has_violation(validate_rows(scratch, root), "alias-unresolved"),
                  "nonvacuity_unresolved_alias_rejected");
        }
        {
            std::vector<CutwireEntryP00_11> scratch = base;
            scratch[4].owner_plane = "L11";
            check(has_violation(validate_rows(scratch, root), "invalid-plane"),
                  "nonvacuity_plane_outside_l0_l10_rejected");
        }
        {
            std::vector<CutwireEntryP00_11> scratch = base;
            scratch[6].canonical_probe = "./build/test_goal_hygiene";
            scratch[6].probe_status = "DECLARED";
            check(has_violation(validate_rows(scratch, root), "declared-probe-not-typed"),
                  "nonvacuity_declared_with_armed_probe_rejected");
        }
    }

    std::printf("RESULT pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
