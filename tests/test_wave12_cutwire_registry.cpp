/*
 * Structural validator for the Wave 12 cut-wire registry table
 * (src/metrology/contract_registry_plans_wave12.inc, 179 entries):
 * CW_A20_*, CW_A26_*, CW_A29_*, CW_41_01..12, CW_42_01..12, CW_43_01..12,
 * CW_CC_01..20, CW_47_01..10, CW_MH_01..32 (Plan 48), CW_NR_01..24 (Plan 49)
 * and the seven Plan 12/25/26 canonical targets named by the Plan 26 aliases.
 *
 * It checks the registration itself, not the frontier engines:
 *   - exactly 179 entries, every id `CW_*`, unique inside the table and not
 *     already owned by another registry table (a collision would be shadowed
 *     by find_cutwire precedence);
 *   - every row has a plan, an L0..L10 plane, an existing owner file, a
 *     non-empty typed token and a canonical probe;
 *   - every RUNNABLE row's probe binary is registered in Makefile TEST_BINS
 *     (a runnable runner, NOT a claimed pass);
 *   - every DECLARED row reconciles to a typed NODATA reason, never to
 *     PRESENT/RUNNABLE;
 *   - find_cutwire() resolves every new id and an unknown id stays absent;
 *   - every Plan 26 canonical target is asserted by its exact id (R408): it
 *     resolves to its owning plan, names its mechanism probe, carries its
 *     honest status and alias link (the two-canonical alias links neither),
 *     and the named mechanism test source contains the evidence token;
 *   - existing table counts stay 90 / 126 / 11 / 292 / 179, while the additive
 *     Plan 40 rows reconcile through verify_cutwires_p32_39() (144 total) and
 *     resolve via find_cutwire() with zero duplicate ids across all tables;
 *   - `cyber attest audit` (JSON and text) prints Wave 12 RUNNABLE/DECLARED and
 *     reconciled present/nodata/red counts equal to the registry report.
 *
 * Build (from the repository root; private build):
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -fPIC -Iinclude tests/test_wave12_cutwire_registry.cpp \
 *       /tmp/opencode/r407/build/contract_registry_priv.o \
 *       /tmp/opencode/r407/build/p31_surface_cmds_priv.o \
 *       -Lbuild -lcyber_harness -Wl,-rpath,$PWD/build \
 *       -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz \
 *       -o /tmp/opencode/r407/build/test_wave12_cutwire_registry
 * (contract_registry.cpp/p31_surface_cmds.cpp are compiled with
 * -fvisibility=hidden in the private build so they override the read-only
 * snapshot library without preempting its own kPlan30Cutwires destructor.)
 */

#include "../src/metrology/contract_registry_plans_wave12.inc"

#include "cyber/contracts.hpp"
#include "cyber/p31_surface_cmds.hpp"
#include "harness_root.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace cm = cyber::metrology;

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

bool valid_plane(std::string_view plane) {
    if (plane.size() < 2 || plane[0] != 'L') return false;
    std::string n(plane.substr(1));
    if (n.empty() || n.size() > 2) return false;
    for (const char ch : n) {
        if (ch < '0' || ch > '9') return false;
    }
    return std::stoi(n) <= 10;
}

std::string read_text(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in),
                       std::istreambuf_iterator<char>());
}

/* Makefile TEST_BINS entries, parsed from the continuation block so a binary
 * named anywhere else in the Makefile cannot count as registered. */
std::set<std::string> test_bins(const fs::path& root) {
    std::set<std::string> out;
    const std::string text = read_text(root / "Makefile");
    const std::size_t start = text.find("TEST_BINS :=");
    if (start == std::string::npos) return out;
    std::size_t pos = start;
    while (pos < text.size()) {
        const std::size_t eol = text.find('\n', pos);
        const std::string line =
            text.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        constexpr std::string_view marker = "$(BUILD_DIR)/";
        std::size_t at = 0;
        while ((at = line.find(marker, at)) != std::string::npos) {
            std::size_t begin = at + marker.size();
            std::size_t end = begin;
            while (end < line.size()) {
                const char ch = line[end];
                const bool name_char = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                                       (ch >= '0' && ch <= '9') || ch == '_';
                if (!name_char) break;
                ++end;
            }
            if (end > begin) out.insert(line.substr(begin, end - begin));
            at = end;
        }
        if (eol == std::string::npos || line.find('\\') == std::string::npos) break;
        pos = eol + 1;
    }
    return out;
}

/* CMakeLists' foreach(t ... ) test registry, parsed the same way so a probe
 * named only in the Makefile is not counted as registered in both builds. */
std::set<std::string> cmake_test_bins(const fs::path& root) {
    std::set<std::string> out;
    const std::string text = read_text(root / "CMakeLists.txt");
    const std::size_t start = text.find("foreach(t");
    if (start == std::string::npos) return out;
    std::size_t pos = text.find('\n', start);
    if (pos == std::string::npos) return out;
    ++pos;
    while (pos < text.size()) {
        const std::size_t eol = text.find('\n', pos);
        const std::string line =
            text.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        std::size_t begin = 0;
        std::size_t end = line.size();
        while (begin < end && (line[begin] == ' ' || line[begin] == '\t' || line[begin] == '\r')) {
            ++begin;
        }
        while (end > begin &&
               (line[end - 1] == ' ' || line[end - 1] == '\t' || line[end - 1] == '\r')) {
            --end;
        }
        const std::string trimmed = line.substr(begin, end - begin);
        if (trimmed == ")") break;
        if (!trimmed.empty() && trimmed.front() != '#') {
            std::size_t at = 0;
            while (at < trimmed.size()) {
                const char ch = trimmed[at];
                const bool name_char = (ch >= 'a' && ch <= 'z') ||
                                       (ch >= 'A' && ch <= 'Z') ||
                                       (ch >= '0' && ch <= '9') || ch == '_';
                if (!name_char) {
                    ++at;
                    continue;
                }
                std::size_t stop = at;
                while (stop < trimmed.size()) {
                    const char c = trimmed[stop];
                    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '_')) {
                        break;
                    }
                    ++stop;
                }
                out.insert(trimmed.substr(at, stop - at));
                at = stop;
            }
        }
        if (eol == std::string::npos) break;
        pos = eol + 1;
    }
    return out;
}

std::vector<std::string> probe_binaries(std::string_view probe) {
    std::vector<std::string> out;
    constexpr std::string_view marker = "./build/";
    std::size_t pos = 0;
    while ((pos = probe.find(marker, pos)) != std::string_view::npos) {
        const std::size_t begin = pos + marker.size();
        std::size_t end = begin;
        while (end < probe.size()) {
            const char ch = probe[end];
            const bool name_char = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                                   (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
            if (!name_char) break;
            ++end;
        }
        if (end > begin) out.emplace_back(probe.substr(begin, end - begin));
        pos = end;
    }
    return out;
}

int g_attest_rc = -1;

std::string run_attest_audit(bool json) {
    char arg0[] = "cyber";
    char arg1[] = "attest";
    char arg2[] = "audit";
    char arg3[] = "--json";
    char* argv_json[] = {arg0, arg1, arg2, arg3, nullptr};
    char* argv_text[] = {arg0, arg1, arg2, nullptr};
    std::ostringstream captured;
    std::streambuf* old = std::cout.rdbuf(captured.rdbuf());
    g_attest_rc = json ? cyber::cli::cmd_attest(4, argv_json)
                       : cyber::cli::cmd_attest(3, argv_text);
    std::cout.rdbuf(old);
    return captured.str();
}

long long json_int_value(const std::string& text, std::string_view key) {
    const std::string needle = "\"" + std::string(key) + "\":";
    const std::size_t at = text.find(needle);
    if (at == std::string::npos) return -1;
    std::size_t pos = at + needle.size();
    if (pos >= text.size() || text[pos] < '0' || text[pos] > '9') return -1;
    long long value = 0;
    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
        value = value * 10 + (text[pos] - '0');
        ++pos;
    }
    return value;
}

long long text_digits_after(const std::string& text, std::size_t pos) {
    if (pos >= text.size() || text[pos] < '0' || text[pos] > '9') return -1;
    long long value = 0;
    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
        value = value * 10 + (text[pos] - '0');
        ++pos;
    }
    return value;
}

long long text_wave12_total(const std::string& text) {
    const std::string needle = "wave12=";
    const std::size_t at = text.find(needle);
    if (at == std::string::npos) return -1;
    return text_digits_after(text, at + needle.size());
}

long long text_wave12_field(const std::string& text, std::string_view key) {
    const std::string needle = "wave12=";
    const std::size_t at = text.find(needle);
    if (at == std::string::npos) return -1;
    const std::string k = std::string(key) + "=";
    std::size_t kp = text.find("," + k, at);
    if (kp == std::string::npos) kp = text.find("(" + k, at);
    if (kp == std::string::npos) return -1;
    kp += 1;
    return text_digits_after(text, kp + k.size());
}

} // namespace

int main() {
    const fs::path root = test_support::harness_root();
    const std::set<std::string> bins = test_bins(root);
    const std::set<std::string> cmake_bins = cmake_test_bins(root);
    check(!bins.empty(), "test_bins_parsed_from_makefile", std::to_string(bins.size()));
    check(!cmake_bins.empty(), "test_bins_parsed_from_cmake",
          std::to_string(cmake_bins.size()));
    check(bins == cmake_bins, "makefile_cmake_test_bin_parity",
          std::to_string(bins.size()) + "/" + std::to_string(cmake_bins.size()));

    const std::size_t count = cm::count_cutwires_wave12();
    const std::vector<cm::CutwireDescriptor> rows = cm::list_cutwires_wave12();
    check(count == 179, "wave12_count_is_179", std::to_string(count));
    check(rows.size() == count, "wave12_list_matches_count");

    const cm::ContractRegistryReport report = cm::verify_cutwires_wave12();
    check(report.total == count, "wave12_report_total", std::to_string(report.total));
    check(report.entries.size() == count, "wave12_report_entries");
    check(report.red == 0, "wave12_report_has_no_red", std::to_string(report.red));
    check(report.passed == count, "wave12_report_all_passed", std::to_string(report.passed));
    bool failures_typed = true;
    for (const auto& failure : report.failures) {
        if (failure.rfind("NODATA:", 0) != 0) failures_typed = false;
    }
    check(failures_typed, "wave12_failures_are_typed_nodata");

    std::set<std::string> ids;
    bool ids_unique = true;
    bool fields_complete = true;
    bool owners_exist = true;
    bool runnable_registered = true;
    bool runnable_in_cmake = true;
    bool runnable_sources_exist = true;
    bool declared_typed = true;
    bool runnable_not_red = true;
    bool resolves = true;
    std::size_t runnable = 0;
    std::size_t declared = 0;

    std::vector<cm::CutwireDescriptor> others = cm::list_all_cutwires();
    for (const auto& d : cm::list_cutwires_p32_39()) others.push_back(d);
    for (const auto& d : cm::list_cutwires_p44()) others.push_back(d);
    for (const auto& d : cm::list_cutwires_plan00_11()) others.push_back(d);
    std::set<std::string> other_ids;
    for (const auto& d : others) other_ids.insert(d.id);

    for (const auto& row : rows) {
        if (!ids.insert(row.id).second) ids_unique = false;
        if (other_ids.count(row.id) != 0) ids_unique = false;
        if (row.id.empty() || row.plan.empty() || !valid_plane(row.owner_plane) ||
            row.owner_file.empty() || row.red_token.empty() || row.canonical_probe.empty()) {
            fields_complete = false;
        }
        if (!fs::exists(root / row.owner_file)) owners_exist = false;

        const auto resolved = cm::find_cutwire(row.id);
        if (!resolved.has_value() || resolved->plan != row.plan) resolves = false;

        if (row.declared_status == "RUNNABLE") {
            ++runnable;
            const std::vector<std::string> named = probe_binaries(row.canonical_probe);
            if (named.empty()) runnable_registered = false;
            for (const auto& binary : named) {
                if (bins.count(binary) == 0) runnable_registered = false;
                if (cmake_bins.count(binary) == 0) runnable_in_cmake = false;
                const fs::path source = root / "tests" / (binary + ".cpp");
                if (!fs::exists(source) || read_text(source).empty()) {
                    runnable_sources_exist = false;
                }
            }
            for (const auto& entry : report.entries) {
                if (entry.id == row.id && entry.state == cm::CutwireState::Red) {
                    runnable_not_red = false;
                }
            }
        } else if (row.declared_status == "DECLARED") {
            ++declared;
            bool typed = false;
            for (const auto& entry : report.entries) {
                if (entry.id != row.id) continue;
                const std::string reason =
                    entry.detail.substr(0, entry.detail.find(';'));
                typed = entry.state == cm::CutwireState::Nodata &&
                        reason.rfind("NODATA:", 0) == 0;
                /* A `probe-not-registered` marker must still be true: if the
                 * runner is now in TEST_BINS the declared absence is stale. */
                constexpr std::string_view kNotRegistered = "NODATA:probe-not-registered:";
                if (typed && reason.rfind(kNotRegistered, 0) == 0) {
                    const std::string binary = reason.substr(kNotRegistered.size());
                    if (bins.count(binary) != 0) typed = false;
                }
            }
            if (!typed) declared_typed = false;
        } else {
            fields_complete = false;
        }
    }

    check(ids_unique, "wave12_ids_unique_and_no_cross_table_collision");
    check(fields_complete, "wave12_rows_structurally_complete");
    check(owners_exist, "wave12_owner_files_exist");
    check(runnable_registered, "wave12_runnable_probes_in_test_bins");
    check(runnable_in_cmake, "wave12_runnable_probes_in_cmake");
    check(runnable_sources_exist, "wave12_runnable_probe_sources_exist");
    check(declared_typed, "wave12_declared_rows_are_typed_nodata");
    check(runnable_not_red, "wave12_runnable_rows_never_red");
    check(resolves, "find_cutwire_resolves_every_wave12_id");
    check(!cm::find_cutwire("CW_WAVE12_NOT_A_WIRE").has_value(),
          "find_cutwire_unknown_wave12_id_absent");
    check(runnable + declared == count, "wave12_status_partition",
          std::to_string(runnable) + " runnable / " + std::to_string(declared) + " declared");
    check(runnable == 51, "wave12_runnable_count_is_51", std::to_string(runnable));
    check(declared == 128, "wave12_declared_count_is_128", std::to_string(declared));
    check(runnable > 0 && declared > 0, "wave12_has_both_states");

    /* --- newly bound probes: registered + assertion token in the source --- */
    struct NewlyBoundProbe {
        const char* id;
        const char* binary;
        const char* evidence;
    };
    const NewlyBoundProbe newly_bound[] = {
        {"CW_A20_PROPOSAL_NO_RECEIPT", "test_workspace_eval", "RED:unreceipted-promotion"},
        {"CW_A20_TRANSFER_NO_ROW", "test_transfer_ledger", "CW_TRANSFER_COPY_40CHAR_NO_ROW"},
        {"CW_A20_TRANSFER_RECEIPT_MISMATCH", "test_transfer_ledger",
         "CW_TRANSFER_RECEIPT_MISMATCH"},
        {"CW_A26_SELF_INDEX_SPECIAL_CASE", "test_plan26_lab_integrity",
         "CW_A26_SELF_INDEX_SPECIAL_CASE"},
        {"CW_A26_SEMANTIC_EDGE_UNEVIDENCED", "test_semantic_edge_eval",
         "RED:semantic-edge-unearned"},
        {"CW_A26_UPGRADE_WITHOUT_ROLLBACK", "test_self_upgrade",
         "test_negative_control_rollback_disabled_leaves_broken"},
        {"CW_A29_MEMORY_TAMPER", "test_plan29_cutwires", "CW_A29_MEMORY_TAMPER"},
        {"CW_A29_ORPHAN_REVISION", "test_plan29_cutwires", "CW_A29_ORPHAN_REVISION"},
        {"CW_A29_PROJECT_MEMORY_BLEED", "test_plan29_cutwires",
         "CW_A29_PROJECT_MEMORY_BLEED"},
        {"CW_A29_PROTOTYPE_LEAK", "test_plan29_cutwires", "CW_A29_PROTOTYPE_LEAK"},
        {"CW_A29_RECEIPT_WITHOUT_JUDGE", "test_plan29_cutwires",
         "CW_A29_RECEIPT_WITHOUT_JUDGE"},
        {"CW_A29_RETRIEVAL_NONDETERMINISTIC", "test_plan29_cutwires",
         "CW_A29_RETRIEVAL_NONDETERMINISTIC"},
        {"CW_A29_UNANCHORED_GOAL", "test_plan29_cutwires", "CW_A29_UNANCHORED_GOAL"},
        {"CW_A29_UNANCHORED_HYPOTHESIS", "test_plan29_cutwires",
         "CW_A29_UNANCHORED_HYPOTHESIS"},
        {"CW_A29_UNEARNED_WINNER", "test_plan29_cutwires", "CW_A29_UNEARNED_WINNER"},
        {"CW_A29_UNGROUNDED_DIAGNOSIS", "test_plan29_cutwires",
         "CW_A29_UNGROUNDED_DIAGNOSIS"},
        {"CW_41_03", "test_long_horizon_ledger", "RED:drift-detected"},
        {"CW_41_12", "test_workflow_engine",
         "enable_pdr_challenger=false makes exactly 1 leaf call"},
        {"CW_47_09", "test_tensor_train", "rank-1 cut-wire must change/raise error"},
    };
    bool newly_bound_ok = true;
    std::size_t newly_bound_seen = 0;
    for (const auto& probe : newly_bound) {
        bool found = false;
        for (const auto& row : rows) {
            if (row.id != probe.id) continue;
            found = true;
            const std::vector<std::string> named = probe_binaries(row.canonical_probe);
            if (row.declared_status != "RUNNABLE") newly_bound_ok = false;
            if (named.size() != 1 || named.front() != probe.binary) newly_bound_ok = false;
            if (bins.count(probe.binary) == 0 || cmake_bins.count(probe.binary) == 0) {
                newly_bound_ok = false;
            }
            const std::string source =
                read_text(root / "tests" / (std::string(probe.binary) + ".cpp"));
            if (source.empty() || source.find(probe.evidence) == std::string::npos) {
                newly_bound_ok = false;
            }
        }
        if (found) {
            ++newly_bound_seen;
        } else {
            newly_bound_ok = false;
        }
    }
    check(newly_bound_ok,
          "wave12_newly_bound_probes_registered_and_assertion_evidence_present",
          std::to_string(newly_bound_seen));
    check(newly_bound_seen == sizeof(newly_bound) / sizeof(newly_bound[0]),
          "wave12_newly_bound_probe_count", std::to_string(newly_bound_seen));

    /* --- Plan 26 canonical targets: exact-id assertions (R409) -----------
     * Each canonical id named by a Plan 26 alias is asserted by its exact id:
     * it must resolve, carry its owning plan, its mechanism probe binary, its
     * honest status and its alias link (or, for the two-canonical alias, no
     * link at all), and the named mechanism test source must really contain
     * the canonical RED token.  Seven rows are RUNNABLE with a registered
     * semantic cut (scripts/verify/cutwire_mutation_cut.sh): the mechanism
     * test keys on the id and the cut disables the guarded production code.
     * Executing those cuts is opt-in (CYBER_CUTWIRE_EXEC=1) because each cold
     * run compiles private mutant objects; without it the absence is typed,
     * never counted as two-sided. */
    struct CanonicalTarget {
        const char* id;
        const char* owning_plan;
        const char* alias;
        const char* second_canonical; // non-null only for the two-canonical alias
        const char* probe_binary;
        const char* mechanism_test;
        const char* mechanism_evidence;
        const char* expected_status;
        const char* cut_expected_token; // "" when no cut is registered
    };
    constexpr CanonicalTarget kCanonicalTargets[] = {
        {"CW_M_UNPOWERED_BAR", "11", "CW_A26_UNCONTROLLED_EVAL", nullptr,
         "test_tournament", "tests/test_tournament.cpp",
         "RED:CW_M_UNPOWERED_BAR", "RUNNABLE", "RED:CW_M_UNPOWERED_BAR"},
        {"CW_M_SEMANTIC_EDGE_UNEVIDENCED", "11", "CW_A26_SEMANTIC_EDGE_UNEVIDENCED",
         nullptr, "test_semantic_edge_eval", "tests/test_semantic_edge_eval.cpp",
         "RED:semantic-edge-precision-below-0.99", "RUNNABLE",
         "RED:CW_M_SEMANTIC_EDGE_UNEVIDENCED"},
        {"CW_D25_FINITE_DATA_THEOREM", "25", "CW_A26_FINITE_DATA_THEOREM", nullptr,
         "test_discovery", "tests/test_discovery.cpp",
         "RED:CW_D25_FINITE_DATA_THEOREM", "RUNNABLE",
         "RED:CW_D25_FINITE_DATA_THEOREM"},
        {"CW_D25_WITNESSLESS_REFUTATION", "25", "CW_A26_WITNESSLESS_REFUTATION",
         nullptr, "test_discovery", "tests/test_discovery.cpp",
         "RED:CW_D25_WITNESSLESS_REFUTATION", "RUNNABLE",
         "RED:CW_D25_WITNESSLESS_REFUTATION"},
        {"CW_D25_ARCHIVE_DOWNGRADE", "25", "CW_A26_ARCHIVE_DOWNGRADE", nullptr,
         "test_discovery", "tests/test_discovery.cpp",
         "RED:CW_D25_ARCHIVE_DOWNGRADE", "RUNNABLE",
         "RED:CW_D25_ARCHIVE_DOWNGRADE"},
        {"CW_A12_VIABILITY_BYPASS", "12", "CW_A26_UNCERTIFIED_ACTION",
         "CW_A12_LYAPUNOV_INCREASE", "test_control_sandbox",
         "tests/test_control_sandbox.cpp", "RED:CW_A12_VIABILITY_BYPASS",
         "RUNNABLE", "RED:CW_A12_VIABILITY_BYPASS"},
        {"CW_A12_LYAPUNOV_INCREASE", "12", "CW_A26_UNCERTIFIED_ACTION",
         "CW_A12_VIABILITY_BYPASS", "test_lyapunov_eprocess",
         "tests/test_lyapunov_eprocess.cpp", "RED:CW_A12_LYAPUNOV_INCREASE",
         "RUNNABLE", "RED:CW_A12_LYAPUNOV_INCREASE"},
    };
    bool canon_present = true;
    bool canon_plan = true;
    bool canon_probe = true;
    bool canon_status = true;
    bool canon_mechanism = true;
    bool canon_alias = true;
    bool canon_cut_registered = true;
    bool canon_two_canonical_unlinked = true;
    std::size_t canon_single_links = 0;
    std::size_t canon_two_canonical_rows = 0;
    std::size_t canon_cuts = 0;
    const std::string cut_script =
        read_text(root / "scripts" / "verify" / "cutwire_mutation_cut.sh");
    for (const auto& target : kCanonicalTargets) {
        bool found = false;
        for (const auto& row : rows) {
            if (row.id != target.id) continue;
            found = true;
            if (row.plan != target.owning_plan) canon_plan = false;
            if (row.declared_status != target.expected_status) canon_status = false;
            const std::vector<std::string> named = probe_binaries(row.canonical_probe);
            if (std::find(named.begin(), named.end(), target.probe_binary) == named.end()) {
                canon_probe = false;
            }
        }
        for (const auto& e : kWave12Cutwires) {
            if (e.id == nullptr || std::string_view(e.id) != target.id) continue;
            const std::string cut = e.cut_probe_cmd != nullptr ? e.cut_probe_cmd : "";
            const std::string tok =
                e.cut_expected_token != nullptr ? e.cut_expected_token : "";
            if (target.cut_expected_token[0] == '\0') {
                if (!cut.empty() || !tok.empty()) canon_cut_registered = false;
            } else {
                ++canon_cuts;
                if (tok != target.cut_expected_token) canon_cut_registered = false;
                if (cut.find(target.id) == std::string::npos ||
                    cut.find("cutwire_mutation_cut.sh") == std::string::npos) {
                    canon_cut_registered = false;
                }
                if (cut_script.find(std::string(target.id) + ")") == std::string::npos) {
                    canon_cut_registered = false;
                }
            }
        }
        if (!found) canon_present = false;
        const std::string source = read_text(root / target.mechanism_test);
        if (source.empty() ||
            source.find(target.mechanism_evidence) == std::string::npos) {
            canon_mechanism = false;
        }
        for (const auto& e : kWave12Cutwires) {
            if (e.id == nullptr || std::string_view(e.id) != target.alias) continue;
            if (target.second_canonical == nullptr) {
                if (e.alias_of == nullptr ||
                    std::string_view(e.alias_of) != target.id) {
                    canon_alias = false;
                } else {
                    ++canon_single_links;
                }
            } else {
                ++canon_two_canonical_rows;
                if (e.alias_of != nullptr) canon_two_canonical_unlinked = false;
                if (!cm::find_cutwire(target.second_canonical).has_value()) {
                    canon_two_canonical_unlinked = false;
                }
            }
        }
    }
    check(canon_present, "canonical_target_ids_registered",
          std::to_string(std::size(kCanonicalTargets)));
    check(canon_plan, "canonical_targets_resolve_to_owning_plan");
    check(canon_probe, "canonical_targets_name_their_mechanism_probe");
    check(canon_status, "canonical_targets_status_is_honest");
    check(canon_mechanism, "canonical_target_mechanism_evidence_present");
    check(canon_cut_registered, "canonical_registered_cuts_are_paired_and_handled");
    check(canon_cuts == 7, "canonical_registered_cut_count_is_7", std::to_string(canon_cuts));
    check(canon_alias, "canonical_single_aliases_link_their_canonical");
    check(canon_single_links == 5, "canonical_single_alias_link_count_is_5",
          std::to_string(canon_single_links));
    check(canon_two_canonical_unlinked,
          "two_canonical_alias_links_neither_and_both_canonicals_exist");
    check(canon_two_canonical_rows == 2, "two_canonical_alias_seen_for_both_rows",
          std::to_string(canon_two_canonical_rows));

    /* Real two-sided execution of the registered cuts is opt-in: each cold
     * run compiles a private mutant object in the scratch tree.  The cut
     * script exits 1 only when the mutant is bitten AND prints the canonical
     * RED token, so a TWO_SIDED verdict here implies the designed token.
     * Without CYBER_CUTWIRE_EXEC the absence is printed as typed NODATA. */
    if (std::getenv("CYBER_CUTWIRE_EXEC") != nullptr) {
        cm::CutwireProbePolicy cut_policy;
        cut_policy.root = root;
        cut_policy.timeout_ms = 900000;
        std::size_t cuts_executed = 0;
        std::size_t cuts_two_sided = 0;
        for (const auto& target : kCanonicalTargets) {
            if (target.cut_expected_token[0] == '\0') continue;
            for (const auto& e : kWave12Cutwires) {
                if (e.id == nullptr || std::string_view(e.id) != target.id) continue;
                const cm::CutwireProbeSpec spec{e.id, e.canonical_probe_cmd,
                                               e.probe_status, e.red_token};
                const cm::CutwireTwoSidedReceipt r =
                    cm::prove_cutwire_two_sided(spec, cut_policy, e.cut_probe_cmd);
                ++cuts_executed;
                std::printf("TWOSIDED %s verdict=%s intact=%s cut=%s\n", r.id.c_str(),
                            r.verdict.c_str(), r.intact_result.c_str(),
                            r.cut_result.c_str());
                if (r.verdict == "TWO_SIDED") ++cuts_two_sided;
                /* prove_cutwire_two_sided() only separates legs by exit code;
                 * the DESIGNED token is asserted here by rerunning the cut
                 * (warm cache) and requiring RED:<id> to open a line. */
                std::string cut_output;
                if (FILE* pipe = ::popen((std::string(e.cut_probe_cmd) + " 2>&1").c_str(), "r")) {
                    char buf[512];
                    while (std::fgets(buf, sizeof buf, pipe) != nullptr) cut_output += buf;
                    ::pclose(pipe);
                }
                const std::string want = std::string("RED:") + e.id;
                bool saw_token = false;
                std::size_t at = 0;
                while (at < cut_output.size()) {
                    const std::size_t eol = cut_output.find('\n', at);
                    const std::string line = cut_output.substr(
                        at, eol == std::string::npos ? std::string::npos : eol - at);
                    if (line.rfind(want, 0) == 0) saw_token = true;
                    if (eol == std::string::npos) break;
                    at = eol + 1;
                }
                check(saw_token, "registered_cut_reports_designed_token", e.id);
            }
        }
        check(cuts_executed == 7, "every_registered_canonical_cut_was_driven",
              std::to_string(cuts_executed));
        check(cuts_two_sided == cuts_executed, "registered_canonical_cuts_are_two_sided",
              std::to_string(cuts_two_sided) + "/" + std::to_string(cuts_executed));
    } else {
        std::printf("NODATA:canonical-cut-execution:not-executed(bounded) "
                    "(set CYBER_CUTWIRE_EXEC=1 to drive the seven registered cuts)\n");
    }

    /* The alias map must document the two-canonical decision and must not
     * contain a row for the alias (one row cannot assert both wires). */
    {
        const std::string map_text =
            read_text(root / "verification" / "CUTWIRE-ALIASES.tsv");
        bool decision_documented = false;
        bool decision_names_both = false;
        bool alias_mapped = false;
        std::istringstream in(map_text);
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            if (line.front() == '#') {
                if (line.find("CW_A26_UNCERTIFIED_ACTION") != std::string::npos) {
                    decision_documented = true;
                }
                if (line.find("CW_A12_VIABILITY_BYPASS") != std::string::npos &&
                    line.find("CW_A12_LYAPUNOV_INCREASE") != std::string::npos) {
                    decision_names_both = true;
                }
                continue;
            }
            if (line.rfind("CW_A26_UNCERTIFIED_ACTION\t", 0) == 0) alias_mapped = true;
        }
        check(decision_documented && decision_names_both,
              "two_canonical_decision_documented_with_both_canonicals");
        check(!alias_mapped, "two_canonical_alias_has_no_single_map_row");
    }

    /* --- additive counts are preserved ---------------------------------- */
    check(cm::kTotalCutwireCount == 90, "plan30_31_count_is_still_90",
          std::to_string(cm::kTotalCutwireCount));
    check(cm::count_cutwires_p32_39() == 126, "plan32_39_count_is_still_126",
          std::to_string(cm::count_cutwires_p32_39()));
    check(cm::count_cutwires_p44() == 11, "plan44_count_is_still_11",
          std::to_string(cm::count_cutwires_p44()));
    check(cm::count_cutwires_plan00_11() == 292, "plan00_11_count_is_still_292",
          std::to_string(cm::count_cutwires_plan00_11()));

    /* --- CW_40 reconciliation + resolution ----------------------------- */
    const cm::ContractRegistryReport p32_39 = cm::verify_cutwires_p32_39();
    check(p32_39.total == 144, "p32_39_report_includes_plan40_total_144",
          std::to_string(p32_39.total));
    check(p32_39.entries.size() == 144, "p32_39_report_entries_include_plan40",
          std::to_string(p32_39.entries.size()));
    check(p32_39.red == 0, "p32_39_report_has_no_red", std::to_string(p32_39.red));
    bool cw40_resolves = true;
    bool cw40_in_report = true;
    bool cw40_nodata = true;
    for (std::size_t i = 1; i <= 18; ++i) {
        char buf[32];
        std::snprintf(buf, sizeof buf, "CW_40_%02zu", i);
        const std::string id(buf);
        const auto found = cm::find_cutwire(id);
        if (!found.has_value() || found->plan != "40" || found->owner_file.empty() ||
            found->canonical_probe.empty()) {
            cw40_resolves = false;
        }
        bool seen = false;
        for (const auto& entry : p32_39.entries) {
            if (entry.id != id) continue;
            seen = true;
            if (entry.state != cm::CutwireState::Nodata) cw40_nodata = false;
        }
        if (!seen) cw40_in_report = false;
    }
    check(cw40_resolves, "find_cutwire_resolves_every_cw40_id_to_plan40");
    check(cw40_in_report, "verify_p32_39_reports_every_cw40_id");
    check(cw40_nodata, "cw40_declared_rows_are_nodata_never_pass");
    check(!cm::find_cutwire("CW_40_99").has_value(), "find_cutwire_unknown_cw40_absent");

    /* --- zero duplicate ids across every registered table incl CW_40 --- */
    {
        std::set<std::string> all_ids;
        bool all_unique = true;
        bool all_cw40_present = true;
        auto add_id = [&](const std::string& id) {
            if (!all_ids.insert(id).second) all_unique = false;
        };
        for (const auto& d : cm::list_all_cutwires()) add_id(d.id);
        for (const auto& d : cm::list_cutwires_p32_39()) add_id(d.id);
        for (const auto& d : cm::list_cutwires_p44()) add_id(d.id);
        for (const auto& d : cm::list_cutwires_plan00_11()) add_id(d.id);
        for (const auto& d : rows) add_id(d.id);
        for (std::size_t i = 1; i <= 18; ++i) {
            char buf[32];
            std::snprintf(buf, sizeof buf, "CW_40_%02zu", i);
            const auto found = cm::find_cutwire(buf);
            if (!found.has_value()) {
                all_cw40_present = false;
            } else {
                add_id(found->id);
            }
        }
        check(all_unique, "all_registry_ids_unique_including_cw40",
              std::to_string(all_ids.size()));
        check(all_cw40_present, "all_cw40_ids_present_in_registry_set");
        check(all_ids.size() == 716, "registry_unique_id_total_is_716",
              std::to_string(all_ids.size()));
    }

    /* --- cyber attest audit prints reconciled Wave 12 counts ------------ */
    {
        const std::string audit_json = run_attest_audit(true);
        check(g_attest_rc == 0, "attest_audit_json_rc0", std::to_string(g_attest_rc));
        check(json_int_value(audit_json, "wave12_total") ==
                  static_cast<long long>(report.total),
              "attest_json_wave12_total_matches_registry");
        check(json_int_value(audit_json, "wave12_runnable") ==
                  static_cast<long long>(runnable),
              "attest_json_wave12_runnable_matches_registry");
        check(json_int_value(audit_json, "wave12_declared") ==
                  static_cast<long long>(declared),
              "attest_json_wave12_declared_matches_registry");
        check(json_int_value(audit_json, "wave12_present") ==
                  static_cast<long long>(report.present),
              "attest_json_wave12_present_matches_registry");
        check(json_int_value(audit_json, "wave12_nodata") ==
                  static_cast<long long>(report.nodata),
              "attest_json_wave12_nodata_matches_registry");
        check(json_int_value(audit_json, "wave12_red") ==
                  static_cast<long long>(report.red),
              "attest_json_wave12_red_matches_registry");
        check(report.present + report.nodata + report.red == report.total,
              "wave12_report_reconciles_every_row");
        check(report.nodata >= declared,
              "wave12_declared_rows_are_nodata_never_pass");

        const std::string audit_text = run_attest_audit(false);
        check(g_attest_rc == 0, "attest_audit_text_rc0", std::to_string(g_attest_rc));
        check(text_wave12_total(audit_text) == static_cast<long long>(report.total),
              "attest_text_wave12_total_matches_registry");
        check(text_wave12_field(audit_text, "runnable") ==
                  static_cast<long long>(runnable),
              "attest_text_wave12_runnable_matches_registry");
        check(text_wave12_field(audit_text, "declared") ==
                  static_cast<long long>(declared),
              "attest_text_wave12_declared_matches_registry");
        check(text_wave12_field(audit_text, "present") ==
                  static_cast<long long>(report.present),
              "attest_text_wave12_present_matches_registry");
        check(text_wave12_field(audit_text, "nodata") ==
                  static_cast<long long>(report.nodata),
              "attest_text_wave12_nodata_matches_registry");
        check(text_wave12_field(audit_text, "red") ==
                  static_cast<long long>(report.red),
              "attest_text_wave12_red_matches_registry");
    }

    std::printf("SUMMARY: %d passed, %d failed (%zu runnable / %zu declared)\n", g_pass,
                g_fail, runnable, declared);
    return g_fail == 0 ? 0 : 1;
}
