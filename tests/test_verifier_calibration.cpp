// tests/test_verifier_calibration.cpp - Plan 30 U02 (CW_30_21).
//
// The verifier-of-the-verifier must be calibrated, not merely present:
//   1. a discriminating oracle kills all 3 perturbations -> power 1.0,
//      verdict CALIBRATED, receipt verifies;
//   2. a vacuous `assert(true)`-style oracle kills none -> power 0.0 < 0.67,
//      verdict RED:weak-verifier (a partially discriminating 1/3 oracle is
//      also RED:weak-verifier, so the 0.67 floor is exercised, not assumed);
//   3. `g++ -fsyntax-only` argv is a smokescreen -> RED:CW_TEST_NOT_PRIMARY
//      via is_generic_test_argv, before any command is run.
// A 1-bit receipt edit must fail verify_verifier_calibration(), so the
// receipt is a real commitment and not a decorative hash.
//
// Build: make BUILD_DIR=build/ctb build/ctb/test_verifier_calibration
//
// Usage: ./test_verifier_calibration [--case <name>] [--emit-json <dir>]
//   --emit-json <dir>  also write the G08 raw artifact (calibration.json) from
//                      this run's measurements into <dir>; nothing is written
//                      when an assertion failed.
//
// `verifier_power_score` is the G08 key (certify_receipts.cpp probe_g08): the
// measured power score of the discriminating oracle the suite calibrates. The
// vacuous and 1/3 oracles are emitted beside it as the scale controls -- they
// must stay below the 0.67 floor, so the score is not a decorative number.

#include "cyber/contracts.hpp"

#include "harness_root.hpp"

#include <unistd.h>

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
using cyber::metrology::calibrate_verifier;
using cyber::metrology::is_generic_test_argv;
using cyber::metrology::kVerifierPowerFloor;
using cyber::metrology::VerifierCalibrationResult;
using cyber::metrology::verify_verifier_calibration;

int g_passed = 0;
int g_failed = 0;

/* Facts recorded by the run, consumed by write_g08_calibration_artifact(). */
struct CalibrationFacts {
    double good_power = 0.0;        /* discriminating oracle: the gate score */
    double vacuous_power = 0.0;     /* control: assert(true) */
    double weak_power = 0.0;        /* control: 1/3 oracle */
    double floor = 0.0;
    bool   good_calibrated = false;
    bool   vacuous_below_floor = false;
    bool   weak_below_floor = false;
    bool   receipts_verify = false;
    bool   tamper_detected = false;
    bool   generic_argv_rejected = false;
};
CalibrationFacts g_facts;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

bool near(double a, double b) { return std::abs(a - b) <= 1e-12; }

// Fixtures live in tests/fixtures; $CYBER_FIXTURE_DIR overrides the directory
// so the cut-wire's non-vacuity can be proved with a violating fixture.
std::string fixture_dir() {
    if (const char* env = std::getenv("CYBER_FIXTURE_DIR"); env != nullptr && *env != '\0') {
        return env;
    }
    return test_support::harness_root() + "/tests/fixtures";
}

bool read_text_fixture(const std::string& name, std::string* out) {
    const fs::path path = fs::path(fixture_dir()) / name;
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::cerr << "[FAIL] cannot open fixture " << path << "\n";
        return false;
    }
    *out = std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
    return true;
}

struct Fixture {
    fs::path base;

    Fixture() {
        base = fs::temp_directory_path() /
               ("test_verifier_calibration_" + std::to_string(::getpid()));
        std::error_code ec;
        fs::remove_all(base, ec);
        fs::create_directories(base, ec);
    }
    ~Fixture() {
        std::error_code ec;
        fs::remove_all(base, ec);
    }

    fs::path write(const std::string& name, const std::string& text) const {
        const fs::path path = base / name;
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << text;
        return path;
    }
};

// A real function whose three mutations each change observable behaviour.
constexpr const char* kDiscriminating = R"cpp(
int classify(int x) {
    if (x > 10) return 99;
    return x + 1;
}

int main() {
    if (classify(1) != 2) return 1;
    if (classify(10) != 11) return 1;
    if (classify(11) != 99) return 1;
    return 0;
}
)cpp";

// Only the first branch is checked: P2 is killed, P1 and P3 survive -> 1/3.
constexpr const char* kWeak = R"cpp(
int classify(int x) {
    if (x > 10) return 99;
    return x + 1;
}

int main() {
    return classify(1) == 2 ? 0 : 1;
}
)cpp";

void power_score_blocks_vacuous_and_generic_argv(Fixture& fx) {
    const std::string compile_tpl = "g++ -std=c++23 -O2 {SRC} -o {BIN}";
    const std::string test_tpl = "{BIN}";

    // 1. Discriminating oracle: 3/3, power 1.0, CALIBRATED.
    const fs::path good_src = fx.write("discriminating.cpp", kDiscriminating);
    const VerifierCalibrationResult good =
        calibrate_verifier(fx.base / "scratch_good", good_src.string(), "classify",
                           compile_tpl, test_tpl);
    g_facts.good_power = good.power_score;
    g_facts.floor = kVerifierPowerFloor;
    g_facts.good_calibrated = good.verdict == "CALIBRATED";
    check(good.killed_mask == 0x7, "discriminating oracle kills P1..P3: " + good.verdict);
    check(near(good.power_score, 1.0), "power score is 1.0");
    check(good.verdict == "CALIBRATED", "discriminating oracle is CALIBRATED");
    check(!good.generic_argv_rejected, "real argv is not generic");
    check(!good.receipt_sha256.empty(), "calibration receipt is hashed");
    check(verify_verifier_calibration(good), "calibration receipt verifies");
    bool evidence_complete = true;
    for (const auto& evidence : good.perturbation_evidence) {
        evidence_complete = evidence_complete && !evidence.empty() &&
                            evidence.find("compile-failed") == std::string::npos;
    }
    check(evidence_complete, "each perturbation carries compiled evidence");

    // 2. Vacuous assert(true) oracle (a real fixture file): 0/3, power 0.0 <
    //    0.67 -> RED:weak-verifier.
    std::string vacuous_text;
    const bool vacuous_fixture = read_text_fixture("vacuous_assert_true_test.cpp", &vacuous_text);
    check(vacuous_fixture && !vacuous_text.empty(), "the vacuous fixture loads");
    check(vacuous_text.find("return 0") != std::string::npos,
          "the fixture oracle asserts nothing (returns 0)");
    const fs::path vacuous_src = fx.write("vacuous.cpp", vacuous_text);
    const VerifierCalibrationResult vacuous =
        calibrate_verifier(fx.base / "scratch_vacuous", vacuous_src.string(), "unused_logic",
                           compile_tpl, test_tpl);
    g_facts.vacuous_power = vacuous.power_score;
    g_facts.vacuous_below_floor = vacuous.power_score < kVerifierPowerFloor;
    check(vacuous.killed_mask == 0x0, "vacuous oracle kills nothing");
    check(near(vacuous.power_score, 0.0), "vacuous power score is 0.0");
    check(vacuous.power_score < kVerifierPowerFloor, "vacuous power is below the 0.67 floor");
    check(vacuous.verdict == "RED:weak-verifier", "vacuous oracle is RED:weak-verifier");
    check(verify_verifier_calibration(vacuous), "the RED receipt is still a valid receipt");

    // Half-discriminating oracle: 1/3 is also below the floor.
    const fs::path weak_src = fx.write("weak.cpp", kWeak);
    const VerifierCalibrationResult weak =
        calibrate_verifier(fx.base / "scratch_weak", weak_src.string(), "classify",
                           compile_tpl, test_tpl);
    g_facts.weak_power = weak.power_score;
    g_facts.weak_below_floor = weak.power_score < kVerifierPowerFloor;
    check(weak.killed_mask == 0x2, "weak oracle kills only P2");
    check(near(weak.power_score, 1.0 / 3.0), "weak power score is 1/3");
    check(weak.power_score < kVerifierPowerFloor, "1/3 is below the 0.67 floor");
    check(weak.verdict == "RED:weak-verifier", "weak oracle is RED:weak-verifier");

    // 3. `g++ -fsyntax-only` never executes the built artifact -> generic argv.
    check(!is_generic_test_argv("{BIN}"), "running the built binary is not generic");
    check(is_generic_test_argv("g++ -fsyntax-only {SRC}"), "-fsyntax-only is generic");
    check(is_generic_test_argv("./build/test_prebuilt"), "a prebuilt test binary is generic");
    check(is_generic_test_argv("/bin/true"), "a no-op command is generic");
    check(!is_generic_test_argv("{BIN} --case power_score_blocks_vacuous_and_generic_argv"),
          "a real case invocation is not generic");

    const VerifierCalibrationResult generic =
        calibrate_verifier(fx.base / "scratch_generic", good_src.string(), "classify",
                           compile_tpl, "g++ -fsyntax-only {SRC}");
    check(generic.generic_argv_rejected, "generic argv is rejected");
    check(generic.verdict == "RED:CW_TEST_NOT_PRIMARY", "generic argv is RED:CW_TEST_NOT_PRIMARY");
    check(generic.killed_mask == 0x0, "generic argv proves nothing");
    check(verify_verifier_calibration(generic), "the generic-argv receipt verifies");
    g_facts.generic_argv_rejected =
        generic.generic_argv_rejected && generic.verdict == "RED:CW_TEST_NOT_PRIMARY";
    g_facts.receipts_verify = verify_verifier_calibration(good) &&
                              verify_verifier_calibration(vacuous) &&
                              verify_verifier_calibration(generic);

    // 4. Degenerate measurements are typed NODATA, never a pass.
    const VerifierCalibrationResult no_compile =
        calibrate_verifier(fx.base / "scratch_no_compile", good_src.string(), "classify", "",
                           test_tpl);
    check(no_compile.verdict == "NODATA:missing-oracle-command",
          "an empty compile command is NODATA:missing-oracle-command");
    check(no_compile.verdict != "CALIBRATED", "a missing oracle is never CALIBRATED");

    const VerifierCalibrationResult unreadable = calibrate_verifier(
        fx.base / "scratch_unreadable", (fx.base / "does_not_exist.cpp").string(), "classify",
        compile_tpl, test_tpl);
    check(unreadable.verdict == "NODATA:target-unreadable",
          "an unreadable target is NODATA:target-unreadable");

    const fs::path plain_src = fx.write("plain.cpp", "int main() { return 0; }\n");
    const VerifierCalibrationResult no_symbol =
        calibrate_verifier(fx.base / "scratch_no_symbol", plain_src.string(), "classify",
                           compile_tpl, test_tpl);
    check(no_symbol.verdict == "NODATA:symbol-body-not-found",
          "a missing symbol body is NODATA:symbol-body-not-found");

    // Too few samples: `return x;` yields no P1/P3 candidate, so only one of the
    // three perturbations is ever generated. That is an incomplete measurement:
    // typed NODATA, never a pass (and never a weak-verifier RED that would blame
    // the verifier for the mutator's shortfall).
    const fs::path thin_src =
        fx.write("thin.cpp", "int thin(int x) { return x; }\nint main() { return 0; }\n");
    const VerifierCalibrationResult thin = calibrate_verifier(
        fx.base / "scratch_thin", thin_src.string(), "thin", compile_tpl, test_tpl);
    check(thin.verdict.rfind("NODATA:insufficient-perturbations:", 0) == 0,
          "too few generated perturbations is typed NODATA, got: " + thin.verdict);
    check(thin.verdict != "CALIBRATED", "an incomplete calibration is not CALIBRATED");
    check(thin.power_score < kVerifierPowerFloor,
          "an incomplete calibration cannot clear the floor");
    check(verify_verifier_calibration(thin), "the NODATA receipt is still a valid receipt");

    // Negative control: a 1-bit edit of the receipt is detected.
    VerifierCalibrationResult tampered = good;
    tampered.killed_mask = static_cast<uint8_t>(good.killed_mask ^ 0x1);
    check(!verify_verifier_calibration(tampered), "a 1-bit mask edit breaks the receipt");
    VerifierCalibrationResult reworded = good;
    reworded.verdict = "RED:weak-verifier";
    check(!verify_verifier_calibration(reworded), "a verdict edit breaks the receipt");
    g_facts.tamper_detected = !verify_verifier_calibration(tampered) &&
                              !verify_verifier_calibration(reworded);
}

/* ---------------------------------------------------------- artifact emit --
 * `--emit-json <dir>` writes the exact raw artifact certify-v1's G08 probe
 * consumes (calibration.json) into <dir>. Every value is measured by this run;
 * nothing is written when an assertion failed (the process still exits
 * non-zero), so a failed run can never be classified PASS. */
std::string json_number(double value) {
    char buffer[64];
    std::snprintf(buffer, sizeof buffer, "%.17g", value);
    return buffer;
}

bool write_g08_calibration_artifact(const fs::path& dir) {
    const auto jb = [](bool value) { return std::string(value ? "true" : "false"); };
    std::string body = "{";
    body += "\"verifier_power_score\":" + json_number(g_facts.good_power);
    body += ",\"verifier_power_floor\":" + json_number(g_facts.floor);
    body += ",\"vacuous_control_power_score\":" + json_number(g_facts.vacuous_power);
    body += ",\"weak_control_power_score\":" + json_number(g_facts.weak_power);
    body += ",\"calibrated_verdict\":" + jb(g_facts.good_calibrated);
    body += ",\"controls_below_floor\":" + jb(g_facts.vacuous_below_floor &&
                                              g_facts.weak_below_floor);
    body += ",\"receipts_verify\":" + jb(g_facts.receipts_verify);
    body += ",\"tamper_detected\":" + jb(g_facts.tamper_detected);
    body += ",\"generic_argv_rejected\":" + jb(g_facts.generic_argv_rejected);
    body += ",\"calibration_passes\":" + std::to_string(g_passed);
    body += ",\"calibration_failures\":" + std::to_string(g_failed);
    body += "}";

    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path path = dir / "calibration.json";
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "test_verifier_calibration: cannot write " << path << "\n";
        return false;
    }
    out << body << "\n";
    std::cout << "G08 artifacts: " << path << "\n";
    return static_cast<bool>(out);
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    std::string emit_dir;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else if (arg == "--emit-json" && i + 1 < argc) {
            emit_dir = argv[++i];
        } else {
            std::cerr << "usage: " << argv[0] << " [--case <name>] [--emit-json <dir>]\n";
            return 2;
        }
    }
    const std::vector<std::string> known = {"power_score_blocks_vacuous_and_generic_argv"};
    if (!case_name.empty()) {
        bool found = false;
        for (const auto& k : known) found = found || k == case_name;
        if (!found) {
            std::cerr << "[FAIL] unknown --case " << case_name << "\n";
            return 2;
        }
        g_passed = 0;
        g_failed = 0;
        { Fixture fx; power_score_blocks_vacuous_and_generic_argv(fx); }
        if (g_failed == 0) {
            if (!emit_dir.empty() && !write_g08_calibration_artifact(emit_dir)) return 1;
            std::cout << "PASS:" << case_name << "\n";
            return 0;
        }
        std::cerr << "RED:verifier:vacuous-test-certified-seal\n";
        return 1;
    }

    { Fixture fx; power_score_blocks_vacuous_and_generic_argv(fx); }

    if (!emit_dir.empty()) {
        if (g_failed == 0) {
            if (!write_g08_calibration_artifact(emit_dir)) return 1;
        } else {
            std::cerr << "test_verifier_calibration: not writing G08 artifacts: "
                      << g_failed << " failure(s)\n";
        }
    }

    std::cout << "verifier_calibration: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
