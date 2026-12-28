/*
 * AMPLIFIER-PRM: the PRM weight in the small-model amplifier is a MEASUREMENT
 * only when CandidatePatch::prm_measured is true.  An unmeasured prm_score is a
 * MODEL prior and must contribute exactly 0 to InterferometricTTCEngine::
 * select_best() and ASTInterferometer::chimera_crossover().
 *
 * Non-vacuity (cut-wire): at run time this test copies
 * src/fleet/amplifier_levi.cpp into a scratch directory, removes the
 * `prm_measured ? ... : 0.0` gate from the copy, builds it as a shared object
 * and runs the SAME case table against it through dlopen.  Every case tagged
 * gate-sensitive must then FAIL and every untagged case must still pass.  The
 * repository source is only read, never modified.
 *
 * Usage: ./test_amplifier_prm [--case <name>|cutwire]
 */

#include "cyber/fleet.hpp"

#include "harness_root.hpp"

#include <dlfcn.h>
#include <unistd.h>

#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

using cyber::fleet::ASTInterferometer;
using cyber::fleet::CandidatePatch;
using cyber::fleet::ChimeraCrossoverResult;
using cyber::fleet::InterferometricTTCEngine;
using cyber::fleet::TtcSelection;

namespace {

constexpr double kEps = 1e-12;

bool near(double a, double b) { return std::abs(a - b) <= kEps; }

std::string fmt(double v) { return std::to_string(v); }

std::string join(const std::vector<std::string>& items) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out += ',';
        out += items[i];
    }
    return out;
}

bool contains(const std::vector<std::string>& items, const std::string& needle) {
    for (const auto& s : items) {
        if (s == needle) return true;
    }
    return false;
}

CandidatePatch cand(const std::string& id, const std::string& code, bool compiles,
                    bool tests_pass, double prm_score, double mutation_kill_rate,
                    bool prm_measured, const std::string& prm_state) {
    CandidatePatch c;
    c.id = id;
    c.code = code;
    c.compiles = compiles;
    c.tests_pass = tests_pass;
    c.prm_score = prm_score;
    c.mutation_kill_rate = mutation_kill_rate;
    c.prm_measured = prm_measured;
    c.prm_state = prm_state;
    return c;
}

using SelectFn = TtcSelection (*)(const std::vector<CandidatePatch>&);
using ChimeraFn = ChimeraCrossoverResult (*)(const std::vector<CandidatePatch>&);

struct PrmOps {
    SelectFn  select = nullptr;
    ChimeraFn chimera = nullptr;
    const char* label = "real";
};

struct CaseOutcome {
    bool        ok = false;
    std::string detail;
};

using CaseFn = CaseOutcome (*)(const PrmOps&);

struct Case {
    const char* name;
    bool        gate_sensitive;
    CaseFn      fn;
};

struct Recorder {
    bool                     verbose = true;
    int                      passed = 0;
    int                      failed = 0;
    std::vector<std::string> failed_names;

    void record(const std::string& name, const CaseOutcome& out) {
        if (out.ok) {
            ++passed;
            if (verbose) std::cout << "[PASS] " << name << '\n';
        } else {
            ++failed;
            failed_names.push_back(name);
            if (verbose) {
                std::cerr << "[FAIL] " << name;
                if (!out.detail.empty()) std::cerr << " (" << out.detail << ")";
                std::cerr << '\n';
            }
        }
    }
};

std::string statement_source(const ChimeraCrossoverResult& res, const std::string& text) {
    for (const auto& st : res.selected_statements) {
        if (st.text == text) return st.source_candidate_id;
    }
    return "<missing>";
}

/* ======================= select_best() cases ======================= */

CaseOutcome case_measured_outranks_higher_unmeasured_prior(const PrmOps& ops) {
    const CandidatePatch measured =
        cand("measured-A", "int a = 1;", true, true, 0.40, 0.50, true, "MEASURED:prm");
    const CandidatePatch prior =
        cand("unmeasured-B", "int b = 2;", true, true, 1.00, 0.50, false, "MODEL:legacy(prior=1.00)");
    const TtcSelection sel = ops.select({measured, prior});
    const bool ok = sel.found && sel.winning_id == "measured-A" &&
                    near(sel.winning_score, 0.6 * 0.40 + 0.4 * 0.50);
    return {ok, "winner=" + sel.winning_id + " score=" + fmt(sel.winning_score) +
                    " expected=0.44 (prior-only would be 0.8)"};
}

CaseOutcome case_unmeasured_prior_contributes_zero(const PrmOps& ops) {
    const CandidatePatch u = cand("u", "int x = 0;", true, true, 0.99, 0.50, false, "MODEL:prior");
    const TtcSelection sel = ops.select({u});
    const bool ok = sel.found && near(sel.winning_score, 0.4 * 0.50);
    return {ok, "score=" + fmt(sel.winning_score) + " expected=" + fmt(0.4 * 0.50)};
}

CaseOutcome case_measured_zero_agrees_with_unmeasured_prior(const PrmOps& ops) {
    const CandidatePatch m0 =
        cand("m0", "int m = 0;", true, true, 0.0, 0.50, true, "MEASURED:prm");
    const CandidatePatch u = cand("u", "int u = 0;", true, true, 0.99, 0.50, false, "MODEL:prior");
    const TtcSelection s_m = ops.select({m0});
    const TtcSelection s_u = ops.select({u});
    const bool ok = s_m.found && s_u.found && near(s_m.winning_score, s_u.winning_score);
    return {ok, "measured0=" + fmt(s_m.winning_score) + " prior=" + fmt(s_u.winning_score)};
}

CaseOutcome case_unmeasured_prior_never_changes_ranking(const PrmOps& ops) {
    const CandidatePatch a = cand("a", "int a = 0;", true, true, 0.10, 0.50, false, "");
    const CandidatePatch b = cand("b", "int b = 0;", true, true, 0.90, 0.50, false, "");
    const TtcSelection s1 = ops.select({a, b});
    const TtcSelection s2 = ops.select({b, a});
    const bool ok = s1.winning_id == "a" && s2.winning_id == "b" &&
                    near(s1.winning_score, s2.winning_score);
    return {ok, "first=" + s1.winning_id + " swapped=" + s2.winning_id +
                    " (prior 0.90 must never win by prior alone)"};
}

CaseOutcome case_select_tie_is_deterministic(const PrmOps& ops) {
    const CandidatePatch a = cand("a", "int a = 0;", true, true, 0.10, 0.50, false, "");
    const CandidatePatch b = cand("b", "int b = 0;", true, true, 0.90, 0.50, false, "");
    const TtcSelection r1 = ops.select({a, b});
    const TtcSelection r2 = ops.select({a, b});
    const bool ok = r1.found && r1.winning_id == r2.winning_id &&
                    near(r1.winning_score, r2.winning_score);
    return {ok, "run1=" + r1.winning_id + " run2=" + r2.winning_id};
}

CaseOutcome case_winning_state_measured(const PrmOps& ops) {
    const CandidatePatch m =
        cand("m", "int m = 0;", true, true, 0.5, 0.5, true, "MODEL:legacy(prior=0.9)");
    const TtcSelection sel = ops.select({m});
    const bool ok = sel.found && sel.winning_state == "MEASURED:prm";
    return {ok, "state=" + sel.winning_state};
}

CaseOutcome case_winning_state_unmeasured_typed(const PrmOps& ops) {
    const CandidatePatch u =
        cand("u", "int u = 0;", true, true, 0.5, 0.5, false, "MODEL:legacy(prior=0.5)");
    const TtcSelection sel = ops.select({u});
    const bool ok = sel.found && sel.winning_state == "MODEL:legacy(prior=0.5)";
    return {ok, "state=" + sel.winning_state};
}

CaseOutcome case_winning_state_unmeasured_empty_is_nodata(const PrmOps& ops) {
    const CandidatePatch u = cand("u", "int u = 0;", true, true, 0.5, 0.5, false, "");
    const TtcSelection sel = ops.select({u});
    const bool ok = sel.found && sel.winning_state == "NODATA:unset";
    return {ok, "state=" + sel.winning_state};
}

CaseOutcome case_winning_state_measured_beats_higher_prior(const PrmOps& ops) {
    const CandidatePatch m =
        cand("measured-A", "int a = 1;", true, true, 0.5, 0.5, true, "MEASURED:prm");
    const CandidatePatch u =
        cand("unmeasured-B", "int b = 2;", true, true, 1.0, 0.5, false, "MODEL:legacy(prior=1.0)");
    const TtcSelection sel = ops.select({m, u});
    const bool ok = sel.found && sel.winning_id == "measured-A" &&
                    sel.winning_state == "MEASURED:prm";
    return {ok, "winner=" + sel.winning_id + " state=" + sel.winning_state};
}

CaseOutcome case_ineligible_candidates_never_win(const PrmOps& ops) {
    const CandidatePatch broken =
        cand("broken", "int b = 0;", false, true, 1.0, 1.0, true, "MEASURED:prm");
    const CandidatePatch failing =
        cand("failing", "int f = 0;", true, false, 1.0, 1.0, false, "MODEL:prior");
    const CandidatePatch good = cand("good", "int g = 0;", true, true, 0.0, 0.25, false, "");
    const TtcSelection sel = ops.select({broken, failing, good});
    const bool ok = sel.found && sel.winning_id == "good" && near(sel.winning_score, 0.4 * 0.25);
    return {ok, "winner=" + sel.winning_id + " score=" + fmt(sel.winning_score)};
}

CaseOutcome case_no_candidates_is_not_found(const PrmOps& ops) {
    const TtcSelection sel = ops.select({});
    return {!sel.found && sel.winning_id.empty(), "found=" + std::string(sel.found ? "1" : "0")};
}

CaseOutcome case_all_ineligible_is_not_found(const PrmOps& ops) {
    const CandidatePatch broken =
        cand("broken", "int b = 0;", false, false, 1.0, 1.0, true, "MEASURED:prm");
    const CandidatePatch failing =
        cand("failing", "int f = 0;", true, false, 1.0, 1.0, false, "MODEL:prior");
    const TtcSelection sel = ops.select({broken, failing});
    return {!sel.found, "found=" + std::string(sel.found ? "1" : "0")};
}

CaseOutcome case_measured_prm_weight_is_0_6(const PrmOps& ops) {
    const CandidatePatch m =
        cand("m", "int m = 0;", true, true, 0.5, 0.0, true, "MEASURED:prm");
    const TtcSelection sel = ops.select({m});
    const bool ok = sel.found && near(sel.winning_score, 0.3);
    return {ok, "score=" + fmt(sel.winning_score) + " expected=0.3"};
}

CaseOutcome case_measured_higher_prm_wins(const PrmOps& ops) {
    const CandidatePatch lo = cand("lo", "int l = 0;", true, true, 0.2, 0.5, true, "MEASURED:prm");
    const CandidatePatch hi = cand("hi", "int h = 0;", true, true, 0.8, 0.5, true, "MEASURED:prm");
    const TtcSelection sel = ops.select({lo, hi});
    return {sel.found && sel.winning_id == "hi", "winner=" + sel.winning_id};
}

CaseOutcome case_measured_mkr_tiebreak(const PrmOps& ops) {
    const CandidatePatch slow = cand("slow", "int s = 0;", true, true, 0.5, 0.2, true, "MEASURED:prm");
    const CandidatePatch fast = cand("fast", "int f = 0;", true, true, 0.5, 0.8, true, "MEASURED:prm");
    const TtcSelection sel = ops.select({slow, fast});
    return {sel.found && sel.winning_id == "fast", "winner=" + sel.winning_id};
}

CaseOutcome case_winner_code_is_selected(const PrmOps& ops) {
    const CandidatePatch lo = cand("lo", "int l = 0;", true, true, 0.2, 0.5, true, "MEASURED:prm");
    const CandidatePatch hi = cand("hi", "int h = 1;", true, true, 0.8, 0.5, true, "MEASURED:prm");
    const TtcSelection sel = ops.select({lo, hi});
    return {sel.found && sel.merged_code == "int h = 1;", "code=" + sel.merged_code};
}

/* ===================== chimera_crossover() cases ===================== */

CaseOutcome case_chimera_measured_wins_slot(const PrmOps& ops) {
    const CandidatePatch measured =
        cand("measured-A", "int x = f();", false, false, 0.50, 0.50, true, "MEASURED:prm");
    const CandidatePatch prior =
        cand("unmeasured-B", "int x = f();", false, false, 1.00, 0.50, false, "MODEL:prior");
    const ChimeraCrossoverResult res = ops.chimera({measured, prior});
    const std::string src = statement_source(res, "int x = f();");
    return {res.merged && src == "measured-A", "slot source=" + src};
}

CaseOutcome case_chimera_unmeasured_prior_contributes_zero(const PrmOps& ops) {
    const CandidatePatch measured =
        cand("A", "int x = f();", false, false, 0.50, 0.50, true, "MEASURED:prm");
    const CandidatePatch b_lo =
        cand("B", "int x = f();", false, false, 0.0, 0.50, false, "MODEL:prior-lo");
    const CandidatePatch b_hi =
        cand("B", "int x = f();", false, false, 0.99, 0.50, false, "MODEL:prior-hi");
    const std::string src_lo = statement_source(ops.chimera({measured, b_lo}), "int x = f();");
    const std::string src_hi = statement_source(ops.chimera({measured, b_hi}), "int x = f();");
    return {src_lo == "A" && src_hi == "A",
            "prior0=" + src_lo + " prior0.99=" + src_hi + " (both must be A)"};
}

CaseOutcome case_chimera_unmeasured_statement_score_no_prm_leg(const PrmOps& ops) {
    const CandidatePatch u = cand("B", "int y = g();", false, false, 0.99, 0.50, false, "MODEL:prior");
    const ChimeraCrossoverResult res = ops.chimera({u});
    const bool ok = res.merged && res.selected_statements.size() == 1 &&
                    near(res.selected_statements[0].score, 0.4 * 0.50);
    return {ok, res.selected_statements.empty()
                    ? std::string("no statement")
                    : "score=" + fmt(res.selected_statements[0].score) + " expected=0.2"};
}

CaseOutcome case_chimera_contributors_only_winners(const PrmOps& ops) {
    const CandidatePatch measured =
        cand("measured-A", "int x = f();", false, false, 0.50, 0.50, true, "MEASURED:prm");
    const CandidatePatch prior =
        cand("unmeasured-B", "int x = f();", false, false, 1.00, 0.50, false, "MODEL:prior");
    const ChimeraCrossoverResult res = ops.chimera({measured, prior});
    const bool ok = res.contributing_candidates.size() == 1 &&
                    res.contributing_candidates[0] == "measured-A";
    return {ok, "contributors=" + join(res.contributing_candidates)};
}

CaseOutcome case_chimera_tie_unmeasured_order(const PrmOps& ops) {
    const CandidatePatch lo =
        cand("first-low", "int z = h();", false, false, 0.1, 0.5, false, "MODEL:low");
    const CandidatePatch hi =
        cand("second-high", "int z = h();", false, false, 0.9, 0.5, false, "MODEL:high");
    const std::string src = statement_source(ops.chimera({lo, hi}), "int z = h();");
    return {src == "first-low", "slot source=" + src + " (prior 0.9 must not win by prior alone)"};
}

CaseOutcome case_chimera_empty_is_typed(const PrmOps& ops) {
    const ChimeraCrossoverResult res = ops.chimera({});
    return {!res.merged && !res.diagnostic.empty(), "diagnostic=" + res.diagnostic};
}

const std::vector<Case>& all_cases() {
    static const std::vector<Case> cases = {
        {"measured_outranks_higher_unmeasured_prior", true,
         case_measured_outranks_higher_unmeasured_prior},
        {"unmeasured_prior_contributes_zero", true, case_unmeasured_prior_contributes_zero},
        {"measured_zero_agrees_with_unmeasured_prior", true,
         case_measured_zero_agrees_with_unmeasured_prior},
        {"unmeasured_prior_never_changes_ranking", true,
         case_unmeasured_prior_never_changes_ranking},
        {"select_tie_is_deterministic", false, case_select_tie_is_deterministic},
        {"winning_state_measured", false, case_winning_state_measured},
        {"winning_state_unmeasured_typed", false, case_winning_state_unmeasured_typed},
        {"winning_state_unmeasured_empty_is_nodata", false,
         case_winning_state_unmeasured_empty_is_nodata},
        {"winning_state_measured_beats_higher_prior", true,
         case_winning_state_measured_beats_higher_prior},
        {"ineligible_candidates_never_win", false, case_ineligible_candidates_never_win},
        {"no_candidates_is_not_found", false, case_no_candidates_is_not_found},
        {"all_ineligible_is_not_found", false, case_all_ineligible_is_not_found},
        {"measured_prm_weight_is_0_6", false, case_measured_prm_weight_is_0_6},
        {"measured_higher_prm_wins", false, case_measured_higher_prm_wins},
        {"measured_mkr_tiebreak", false, case_measured_mkr_tiebreak},
        {"winner_code_is_selected", false, case_winner_code_is_selected},
        {"chimera_measured_wins_slot", true, case_chimera_measured_wins_slot},
        {"chimera_unmeasured_prior_contributes_zero", true,
         case_chimera_unmeasured_prior_contributes_zero},
        {"chimera_unmeasured_statement_score_no_prm_leg", true,
         case_chimera_unmeasured_statement_score_no_prm_leg},
        {"chimera_contributors_only_winners", true, case_chimera_contributors_only_winners},
        {"chimera_tie_unmeasured_order", true, case_chimera_tie_unmeasured_order},
        {"chimera_empty_is_typed", false, case_chimera_empty_is_typed},
    };
    return cases;
}

/* ===================== cut-wire (non-vacuity) ===================== */

bool read_text(const fs::path& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream oss;
    oss << in.rdbuf();
    *out = oss.str();
    return true;
}

bool write_text(const fs::path& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out << content;
    return static_cast<bool>(out);
}

std::string replace_all(std::string s, const std::string& from, const std::string& to, int* count) {
    int n = 0;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
        ++n;
    }
    *count = n;
    return s;
}

struct CutwireLib {
    bool        ok = false;
    std::string detail;
    PrmOps      ops;
    void*       handle = nullptr;
};

CutwireLib build_cutwire(const fs::path& root, const fs::path& scratch) {
    CutwireLib lib;
    const fs::path source = root / "src" / "fleet" / "amplifier_levi.cpp";
    std::string code;
    if (!read_text(source, &code)) {
        lib.detail = "cannot read " + source.string();
        return lib;
    }

    const std::string gate = "c.prm_measured ? 0.6 * c.prm_score : 0.0";
    int replaced = 0;
    code = replace_all(std::move(code), gate, "0.6 * c.prm_score", &replaced);
    if (replaced != 2) {
        lib.detail = "expected 2 gate sites in amplifier_levi.cpp, found " + std::to_string(replaced);
        return lib;
    }

    code +=
        "\n\nextern \"C\" cyber::fleet::TtcSelection amp_prm_cutwire_select_best(\n"
        "    const std::vector<cyber::fleet::CandidatePatch>& candidates) {\n"
        "    return cyber::fleet::InterferometricTTCEngine::select_best(candidates);\n"
        "}\n"
        "extern \"C\" cyber::fleet::ChimeraCrossoverResult amp_prm_cutwire_chimera_crossover(\n"
        "    const std::vector<cyber::fleet::CandidatePatch>& candidates) {\n"
        "    return cyber::fleet::ASTInterferometer::chimera_crossover(candidates);\n"
        "}\n";

    const fs::path src_copy = scratch / "amplifier_levi_cutwire.cpp";
    const fs::path so_path = scratch / "libamplifier_cutwire.so";
    const fs::path log_path = scratch / "cutwire_build.log";
    if (!write_text(src_copy, code)) {
        lib.detail = "cannot write " + src_copy.string();
        return lib;
    }

    std::string cmd = "g++ -std=c++23 -O2 -mavx2 -mfma -fno-fast-math -ffp-contract=off "
                      "-fPIC -shared -Wl,-Bsymbolic -I'" +
                      (root / "include").string() + "' '" + src_copy.string() + "' -o '" +
                      so_path.string() + "' >'" + log_path.string() + "' 2>&1";
    const int rc = std::system(cmd.c_str());
    if (rc != 0) {
        std::string log;
        read_text(log_path, &log);
        if (log.size() > 600) log = log.substr(log.size() - 600);
        lib.detail = "cut-wire build failed (rc=" + std::to_string(rc) + "): " + log;
        return lib;
    }

    void* handle = dlopen(so_path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        lib.detail = std::string("dlopen failed: ") + dlerror();
        return lib;
    }
    auto select = reinterpret_cast<SelectFn>(dlsym(handle, "amp_prm_cutwire_select_best"));
    auto chimera = reinterpret_cast<ChimeraFn>(dlsym(handle, "amp_prm_cutwire_chimera_crossover"));
    if (select == nullptr || chimera == nullptr) {
        lib.detail = std::string("dlsym failed: ") + dlerror();
        dlclose(handle);
        return lib;
    }

    lib.handle = handle;
    lib.ops = PrmOps{select, chimera, "cutwire"};
    lib.ok = true;
    return lib;
}

void run_cutwire_demo(Recorder& rec, const fs::path& root, const fs::path& scratch) {
    CutwireLib lib = build_cutwire(root, scratch);
    rec.record("cutwire_builds", {lib.ok, lib.detail});
    if (!lib.ok) return;

    Recorder sub;
    sub.verbose = false;
    for (const auto& c : all_cases()) sub.record(c.name, c.fn(lib.ops));

    std::vector<std::string> gate_still_passing;
    std::vector<std::string> gate_failing;
    std::vector<std::string> ungated_unexpectedly_failing;
    int ungated_passing = 0;
    for (const auto& c : all_cases()) {
        const bool failed = contains(sub.failed_names, c.name);
        if (c.gate_sensitive) {
            (failed ? gate_failing : gate_still_passing).push_back(c.name);
        } else if (failed) {
            ungated_unexpectedly_failing.push_back(c.name);
        } else {
            ++ungated_passing;
        }
    }

    rec.record("cutwire_gate_cases_fail",
               {!gate_failing.empty() && gate_still_passing.empty(),
                "failed=" + std::to_string(gate_failing.size()) + "/" +
                    std::to_string(gate_failing.size() + gate_still_passing.size()) +
                    (gate_still_passing.empty()
                         ? std::string()
                         : " still passing: " + join(gate_still_passing))});
    rec.record("cutwire_ungated_cases_still_pass",
               {ungated_unexpectedly_failing.empty(),
                "passed=" + std::to_string(ungated_passing) +
                    (ungated_unexpectedly_failing.empty()
                         ? std::string()
                         : " unexpectedly failed: " + join(ungated_unexpectedly_failing))});
    if (rec.verbose) {
        std::cout << "[CUTWIRE] gate-sensitive failed=" << gate_failing.size() << "/"
                  << (gate_failing.size() + gate_still_passing.size())
                  << ", ungated passed=" << ungated_passing << '\n';
    }

    dlclose(lib.handle);
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--case") case_name = argv[i + 1];
    }

    std::error_code ec;
    const fs::path scratch =
        fs::temp_directory_path(ec) / ("test_amp_prm_" + std::to_string(::getpid()));
    if (ec) {
        std::cerr << "[FAIL] no temp directory: " << ec.message() << '\n';
        return 1;
    }
    fs::remove_all(scratch, ec);
    fs::create_directories(scratch, ec);

    const fs::path root = test_support::harness_root();
    const PrmOps real_ops{&InterferometricTTCEngine::select_best,
                          &ASTInterferometer::chimera_crossover, "real"};

    Recorder rec;
    bool case_found = case_name.empty();

    if (case_name.empty()) {
        for (const auto& c : all_cases()) rec.record(c.name, c.fn(real_ops));
    } else if (case_name == "cutwire") {
        case_found = true;
    } else {
        for (const auto& c : all_cases()) {
            if (case_name == c.name) {
                rec.record(c.name, c.fn(real_ops));
                case_found = true;
            }
        }
    }
    if (!case_found) {
        std::cerr << "[FAIL] unknown --case " << case_name << '\n';
        fs::remove_all(scratch, ec);
        return 2;
    }

    if (case_name.empty() || case_name == "cutwire") {
        run_cutwire_demo(rec, root, scratch);
    }

    std::cout << "\nSummary: " << rec.passed << " passed, " << rec.failed << " failed.\n";
    if (rec.failed == 0) {
        fs::remove_all(scratch, ec);
        return 0;
    }
    std::cerr << "scratch kept at " << scratch.string() << '\n';
    return 1;
}
