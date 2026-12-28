/*
 * tests/test_cleanroom_polyglot.cpp - Plan 31 lane P31-L14.3 (CW_31_15).
 *
 * Covers U37 (clean-room Spec IR extraction + default-deny rights + the
 * 40-char verbatim-run firewall) and W20 (spec IR -> C++23 synthesis with a
 * differential I/O equivalence oracle and a TransferReceipt).
 *
 * The tests are deliberately non-vacuous: a wrong synthesis hook must fail the
 * oracle, a verbatim 45-char copy must be caught, and a quarantined source must
 * write zero bytes.
 */

#include "cyber/cleanroom_transfer.hpp"
#include "cyber/polyglot_synth.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include <unistd.h>

using namespace cyber::transfer;

namespace {

namespace fs = std::filesystem;

int failures = 0;
int checks = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++checks;                                                                \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

#define CHECK_EQ(a, b)                                                              \
    do {                                                                            \
        ++checks;                                                                   \
        if ((a) != (b)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #a, #b); \
            ++failures;                                                             \
        }                                                                           \
    } while (0)

#define CHECK_CONTAINS(haystack, needle)                                            \
    do {                                                                            \
        ++checks;                                                                   \
        const std::string hay_ = (haystack);                                         \
        const std::string nee_ = (needle);                                           \
        if (hay_.find(nee_) == std::string::npos) {                                  \
            std::fprintf(stderr, "FAIL %s:%d: '%s' does not contain '%s'\n",         \
                         __FILE__, __LINE__, hay_.c_str(), nee_.c_str());            \
            ++failures;                                                             \
        }                                                                           \
    } while (0)

fs::path scratch_root() {
    const fs::path preferred = "/tmp/opencode";
    std::error_code ec;
    fs::path base = fs::is_directory(preferred, ec) ? preferred : fs::temp_directory_path();
    return base / ("p31l143_cleanroom_" + std::to_string(::getpid()));
}

KernelStep op(KernelOp which, std::int64_t a = 1, std::int64_t b = 0,
              std::uint32_t width = 0) {
    KernelStep step;
    step.op = which;
    step.a = a;
    step.b = b;
    step.width = width;
    return step;
}

KernelSpec sample_spec() {
    KernelSpec spec;
    spec.symbol = "cleanroom_kernel";
    spec.steps = {
        op(KernelOp::ScaleOffset, 3, 7),
        op(KernelOp::XorMix, 13),
        op(KernelOp::WindowMax, 1, 0, 4),
        op(KernelOp::PrefixSum),
        op(KernelOp::Clamp, -1000, 1000),
        op(KernelOp::SortAscending),
    };
    return spec;
}

CleanRoomSpecIr make_ir(const KernelSpec& spec, std::string rights_class = "Permissive") {
    CleanRoomSpecIr ir;
    ir.ir_id = "cleanroom-ir:repo_test:" + spec.symbol + ":c0ffee";
    ir.source_repo_uid = "repo_test";
    ir.source_commit = "c0ffee0123456789";
    ir.source_rights_class = std::move(rights_class);
    ir.behavioral_spec_json = to_behavioral_spec_json(spec);
    ir.property_invariants = kernel_spec_invariants(spec);
    ir.ir_sha256 = compute_ir_sha256(ir);
    return ir;
}

TranspileJob make_job(const fs::path& target) {
    TranspileJob job;
    job.source_repo_uid = "repo_test";
    job.source_commit = "c0ffee0123456789";
    job.source_symbol_uid = "cleanroom_kernel";
    job.source_lang = "python";
    job.target_lang = "cpp23";
    job.target_repo_root = target;
    job.clean_room_required = true;
    return job;
}

/* A structurally unlike reference: Python control flow, no C++ boilerplate. */
const char* kReferenceSource =
    "def cleanroom_kernel(values):\n"
    "    # behavioural contract only: same length, deterministic, wrapping int64\n"
    "    acc = 0\n"
    "    out = []\n"
    "    for item in values:\n"
    "        acc = (acc + item) & 0xFFFFFFFFFFFFFFFF\n"
    "        out.append(acc)\n"
    "    return sorted(out)\n";

/* A 45-char non-trivial line that must never survive a transfer verbatim. */
const char* kCopiedLine = "    total = sum(values) & 0xFFFFFFFFFFFFFFFF";

void test_firewall() {
    const std::string source =
        std::string("def kernel(values):\n") +
        "    # accumulate with wrapping arithmetic, then normalise\n" + kCopiedLine + "\n" +
        "    return [total, len(values), min(values), max(values)]\n";

    // 45-char verbatim copy -> caught.
    const std::string copied =
        std::string("// ported\n") + kCopiedLine +
        "\nstd::vector<std::int64_t> k(const std::vector<std::int64_t>& in);\n";
    std::string offending;
    CHECK(!passes_40char_cleanroom_firewall(source, copied, &offending));
    CHECK_EQ(offending.size(), std::size_t{40});
    CHECK(source.find(offending) != std::string::npos);
    CHECK(copied.find(offending) != std::string::npos);

    // Independently structured equivalent -> passes.
    const std::string independent =
        "std::vector<std::int64_t> kernel(const std::vector<std::int64_t>& in) {\n"
        "    std::uint64_t folded = 0;\n"
        "    for (std::int64_t x : in) folded += static_cast<std::uint64_t>(x);\n"
        "    std::vector<std::int64_t> out = in;\n"
        "    std::sort(out.begin(), out.end());\n"
        "    out.push_back(static_cast<std::int64_t>(folded));\n"
        "    return out;\n"
        "}\n";
    CHECK(passes_40char_cleanroom_firewall(source, independent, nullptr));

    // One byte inside the copied 45-char line changed -> no verbatim 40-run.
    std::string near_miss = copied;
    const std::size_t at = near_miss.find(kCopiedLine) + 20;
    near_miss[at] = near_miss[at] == 'x' ? 'y' : 'x';
    CHECK(passes_40char_cleanroom_firewall(source, near_miss, nullptr));

    // Boundaries: short inputs cannot carry a 40-char run; exactly 40 does.
    const std::string thirty_nine(39, 'q');
    CHECK(passes_40char_cleanroom_firewall(thirty_nine, thirty_nine, nullptr));
    const std::string forty(40, 'q');
    CHECK(!passes_40char_cleanroom_firewall(forty, forty, nullptr));
    CHECK(passes_40char_cleanroom_firewall(std::string_view{}, std::string_view{}, nullptr));

    // Linear-work smoke on 1 MiB inputs: the planted run is still found.
    std::string big_source(1u << 20, 'a');
    const std::string needle = "the-quick-brown-fox-jumps-over-the-lazy-dog-0123456789";
    big_source.replace(700000, needle.size(), needle);
    std::string big_generated(1u << 20, 'b');
    big_generated.replace(123456, needle.size(), needle);
    const auto start = std::chrono::steady_clock::now();
    std::string big_offending;
    const bool big_pass = passes_40char_cleanroom_firewall(big_source, big_generated, &big_offending);
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
                             std::chrono::steady_clock::now() - start)
                             .count();
    CHECK(!big_pass);
    CHECK_EQ(big_offending.size(), std::size_t{40});
    std::printf("firewall 1MiB x 1MiB: %lld us (informational; no timing assertion)\n",
                static_cast<long long>(elapsed));
}

void test_rights_and_extraction() {
    const KernelSpec spec = sample_spec();

    CleanRoomSource permissive;
    permissive.repo_uid = "repo_permissive";
    permissive.commit = "c0ffee0123456789";
    permissive.rights.cls = cyber::workspace::RightsClass::Permissive;
    permissive.symbols.push_back({.symbol_uid = spec.symbol,
                                  .behavioral_spec_json = to_behavioral_spec_json(spec),
                                  .property_invariants = kernel_spec_invariants(spec)});

    CleanRoomSource quarantine;
    quarantine.repo_uid = "repo_quarantine";
    quarantine.commit = "deadbeef";
    // rights is default-constructed: UnknownQuarantine, not owned.
    quarantine.symbols.push_back({.symbol_uid = spec.symbol,
                                  .behavioral_spec_json = to_behavioral_spec_json(spec),
                                  .property_invariants = {}});

    CleanRoomSource no_commit;
    no_commit.repo_uid = "repo_no_commit";
    no_commit.rights.cls = cyber::workspace::RightsClass::OwnerAuthorized;
    no_commit.symbols.push_back({.symbol_uid = spec.symbol,
                                 .behavioral_spec_json = to_behavioral_spec_json(spec),
                                 .property_invariants = {}});

    CleanRoomSource raw_code;
    raw_code.repo_uid = "repo_raw_code";
    raw_code.commit = "abc123";
    raw_code.rights.cls = cyber::workspace::RightsClass::Permissive;
    raw_code.symbols.push_back({.symbol_uid = "leaky",
                                .behavioral_spec_json =
                                    R"({"symbol":"leaky","implementation":"for (auto& x : v) x += 1;"})",
                                .property_invariants = {}});

    CleanRoomCatalog catalog;
    catalog.add_source(permissive);
    catalog.add_source(quarantine);
    catalog.add_source(no_commit);
    catalog.add_source(raw_code);
    CHECK_EQ(catalog.size(), std::size_t{4});

    bool threw = false;
    try {
        catalog.add_source(permissive);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);

    // OwnerAuthorized / Permissive pass.
    CHECK(rights_gate(cyber::workspace::RightsBasis{
              .cls = cyber::workspace::RightsClass::Permissive,
              .operator_owned = false,
              .owner_authorized = false,
              .third_party_license = false,
              .reason = {}})
              .has_value());
    // Quarantine is refused with the plan's exact token.
    const auto denied = rights_gate(cyber::workspace::RightsBasis{});
    CHECK(!denied.has_value());
    CHECK_EQ(denied.error(), std::string("NODATA:rights-denied"));
    // Unknown class names are denied, never treated as permissive.
    CHECK(!rights_gate_for_class("Bogus").has_value());
    CHECK(!rights_gate_for_class("").has_value());
    CHECK(!rights_gate_for_class("UnknownQuarantine").has_value());
    CHECK(rights_gate_for_class("OwnerAuthorized").has_value());

    auto ir = extract_cleanroom_ir(catalog, "repo_permissive", spec.symbol);
    CHECK(ir.has_value());
    if (ir) {
        CHECK_EQ(ir->source_repo_uid, std::string("repo_permissive"));
        CHECK_EQ(ir->source_commit, std::string("c0ffee0123456789"));
        CHECK_EQ(ir->source_rights_class, std::string("Permissive"));
        CHECK_EQ(ir->behavioral_spec_json, to_behavioral_spec_json(spec));
        CHECK_EQ(ir->property_invariants.size(), kernel_spec_invariants(spec).size());
        CHECK_EQ(ir->ir_sha256.size(), std::size_t{64});
        CHECK_EQ(ir->ir_sha256, compute_ir_sha256(*ir));
    }

    const auto quarantined = extract_cleanroom_ir(catalog, "repo_quarantine", spec.symbol);
    CHECK(!quarantined.has_value());
    CHECK_EQ(quarantined.error(), std::string("NODATA:rights-denied"));

    const auto missing_repo = extract_cleanroom_ir(catalog, "repo_absent", spec.symbol);
    CHECK(!missing_repo.has_value());
    CHECK_EQ(missing_repo.error(), std::string("NODATA:source-not-found"));

    const auto missing_symbol = extract_cleanroom_ir(catalog, "repo_permissive", "nope");
    CHECK(!missing_symbol.has_value());
    CHECK_EQ(missing_symbol.error(), std::string("NODATA:symbol-not-found"));

    const auto missing_commit = extract_cleanroom_ir(catalog, "repo_no_commit", spec.symbol);
    CHECK(!missing_commit.has_value());
    CHECK_EQ(missing_commit.error(), std::string("NODATA:source-commit-missing"));

    const auto leaky = extract_cleanroom_ir(catalog, "repo_raw_code", "leaky");
    CHECK(!leaky.has_value());
    CHECK_CONTAINS(leaky.error(), "RED:spec-contains-raw-code");

    // Fenced code blocks are raw code too.
    const auto fenced = validate_behavioral_spec(R"({"note":"```cpp\nint x;\n```"})");
    CHECK(!fenced.has_value());
    CHECK_CONTAINS(fenced.error(), "RED:spec-contains-raw-code");
    // Unparsable JSON is typed absence, not a silent pass.
    CHECK_CONTAINS(validate_behavioral_spec("{").error(), "NODATA:spec-unparsable-json");
    // A plain behavioral object passes the lint.
    CHECK(validate_behavioral_spec(to_behavioral_spec_json(spec)).has_value());
}

void test_spec_ir_roundtrip() {
    const KernelSpec spec = sample_spec();
    const std::string encoded = to_behavioral_spec_json(spec);
    const auto decoded = kernel_spec_from_json(encoded);
    CHECK(decoded.has_value());
    if (decoded) {
        CHECK_EQ(decoded->symbol, spec.symbol);
        CHECK_EQ(decoded->steps.size(), spec.steps.size());
        for (std::size_t i = 0; i < spec.steps.size(); ++i) {
            CHECK_EQ(static_cast<int>((*decoded).steps[i].op),
                     static_cast<int>(spec.steps[i].op));
            CHECK_EQ((*decoded).steps[i].a, spec.steps[i].a);
            CHECK_EQ((*decoded).steps[i].b, spec.steps[i].b);
            CHECK_EQ((*decoded).steps[i].width, spec.steps[i].width);
        }
    }

    const CleanRoomSpecIr ir = make_ir(spec);
    const auto from_ir = kernel_spec_from_ir(ir);
    CHECK(from_ir.has_value());

    CHECK_CONTAINS(kernel_spec_from_json("not json").error(), "NODATA:spec-unparsable-json");
    CHECK_CONTAINS(kernel_spec_from_json(R"({"symbol":"k","steps":[]})").error(),
                   "RED:invalid-spec:steps-missing");

    KernelSpec bad_clamp = spec;
    bad_clamp.steps = {op(KernelOp::Clamp, 10, -10)};
    CHECK_CONTAINS(validate_kernel_spec(bad_clamp).error(), "clamp-bounds");

    KernelSpec bad_xor = spec;
    bad_xor.steps = {op(KernelOp::XorMix, 0)};
    CHECK_CONTAINS(validate_kernel_spec(bad_xor).error(), "xor-shift");

    KernelSpec bad_window = spec;
    bad_window.steps = {op(KernelOp::WindowMax, 1, 0, 0)};
    CHECK_CONTAINS(validate_kernel_spec(bad_window).error(), "window-width");

    KernelSpec empty;
    CHECK_CONTAINS(validate_kernel_spec(empty).error(), "empty-pipeline");

    // render is deterministic and names the kernel.
    const std::string rendered = render_cpp23_source(spec);
    CHECK_EQ(rendered, render_cpp23_source(spec));
    CHECK_CONTAINS(rendered, "std::vector<std::int64_t> cleanroom_kernel(");
    CHECK_CONTAINS(rendered, "#include <cstdint>");
    CHECK_CONTAINS(rendered, "// No source text was copied into this file.");
}

void test_differential_oracle() {
    const KernelSpec spec = sample_spec();
    const KernelFn reference = reference_kernel(spec);
    const KernelFn synthesized = synthesize_cpp23_lowering(spec);

    const std::vector<InputBuffer> corpus = make_differential_corpus(spec, 500, 0x31C1EA4C0DEULL);
    CHECK(corpus.size() >= 500);
    // Same seed -> same corpus.
    CHECK(make_differential_corpus(spec, 500, 0x31C1EA4C0DEULL) == corpus);

    const DifferentialReport report = run_differential_oracle(reference, synthesized, corpus);
    CHECK_EQ(report.cases, static_cast<std::uint32_t>(corpus.size()));
    CHECK(report.cases >= 500);
    CHECK_EQ(report.exact_matches, report.cases);
    CHECK(report.all_match());
    CHECK(report.mismatches.empty());

    // Non-vacuity 1: a deliberately wrong synthesis (last element off by one).
    const TargetSynthesisHook wrong_hook = [](const KernelSpec& kernel) {
        const KernelFn good = synthesize_cpp23_lowering(kernel);
        return [good](const InputBuffer& in) {
            OutputBuffer out = good(in);
            if (!out.empty()) out.back() = static_cast<std::int64_t>(
                                              static_cast<std::uint64_t>(out.back()) + 1u);
            return out;
        };
    };
    const DifferentialReport wrong =
        run_differential_oracle(reference, wrong_hook(spec), corpus);
    CHECK(!wrong.all_match());
    CHECK(wrong.exact_matches < wrong.cases);
    CHECK(!wrong.mismatches.empty());

    // Non-vacuity 2: dropping the last stage changes the function.
    KernelSpec truncated = spec;
    truncated.steps.pop_back();
    const DifferentialReport dropped = run_differential_oracle(
        reference, synthesize_cpp23_lowering(truncated), corpus);
    CHECK(!dropped.all_match());

    // Non-vacuity 3: an empty corpus is never green.
    const DifferentialReport empty = run_differential_oracle(reference, synthesized, {});
    CHECK_EQ(empty.cases, std::uint32_t{0});
    CHECK(!empty.all_match());

    // A constant candidate fails on real inputs.
    const KernelFn constant = [](const InputBuffer& in) { return OutputBuffer(in.size(), 0); };
    CHECK(!run_differential_oracle(reference, constant, corpus).all_match());
}

void test_pipeline() {
    static_assert(std::is_same_v<TransferReceipt, TranspileReceipt>);
    const KernelSpec spec = sample_spec();
    const CleanRoomSpecIr ir = make_ir(spec);
    const fs::path root = scratch_root() / "pipeline";
    std::error_code ec;
    fs::remove_all(root, ec);

    // 1. Certified path: 500+ differential cases, exact parity, artifact written.
    {
        const fs::path target = root / "certified";
        TranspileOptions options;
        options.firewall_source_text = kReferenceSource;
        const TransferReceipt receipt =
            transpile_cleanroom(ir, make_job(target), options);
        CHECK(receipt.rights_cleared);
        CHECK(receipt.plagiarism_40char_clean);
        CHECK(receipt.differential_cases >= 500);
        CHECK_EQ(receipt.exact_io_matches, receipt.differential_cases);
        CHECK_EQ(receipt.verdict, std::string("TRANSPILED_CERTIFIED"));
        CHECK_EQ(receipt.receipt_sha256.size(), std::size_t{64});
        CHECK_EQ(receipt.receipt_sha256, compute_receipt_sha256(receipt));
        const fs::path artifact = target / "cleanroom_kernel.cpp";
        CHECK(fs::is_regular_file(artifact, ec));
        std::ifstream in(artifact);
        std::stringstream buffer;
        buffer << in.rdbuf();
        CHECK_CONTAINS(buffer.str(), "cleanroom_kernel");

        // Determinism: same inputs -> same receipt hash, no artifact write needed.
        TranspileOptions again = options;
        again.write_artifact = false;
        const TransferReceipt second = transpile_cleanroom(ir, make_job(target), again);
        CHECK_EQ(second.receipt_sha256, receipt.receipt_sha256);
    }

    // 2. UnknownQuarantine: RED:rights-denied, zero bytes written.
    {
        const fs::path target = root / "quarantine";
        const CleanRoomSpecIr quarantined = make_ir(spec, "UnknownQuarantine");
        TranspileOptions options;
        options.firewall_source_text = kReferenceSource;
        const TransferReceipt receipt = transpile_cleanroom(quarantined, make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("RED:rights-denied"));
        CHECK(!receipt.rights_cleared);
        CHECK(!receipt.plagiarism_40char_clean);
        CHECK_EQ(receipt.differential_cases, std::uint32_t{0});
        CHECK_EQ(receipt.exact_io_matches, std::uint32_t{0});
        CHECK(!fs::exists(target, ec) ||
              (fs::is_empty(target, ec)));

        // An unparsable rights class is denied the same way (default-deny).
        const CleanRoomSpecIr unknown = make_ir(spec, "TrustMe");
        const TransferReceipt unknown_receipt =
            transpile_cleanroom(unknown, make_job(target), options);
        CHECK_EQ(unknown_receipt.verdict, std::string("RED:rights-denied"));
        CHECK(!fs::exists(target, ec) || fs::is_empty(target, ec));
    }

    // 3. Verbatim copy -> RED:cleanroom-40char-violation, zero bytes written.
    {
        const fs::path target = root / "copied";
        TranspileOptions options;
        options.firewall_source_text = render_cpp23_source(spec); // exact copy
        const TransferReceipt receipt = transpile_cleanroom(ir, make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("RED:cleanroom-40char-violation"));
        CHECK(receipt.rights_cleared);
        CHECK(!receipt.plagiarism_40char_clean);
        CHECK_EQ(receipt.differential_cases, std::uint32_t{0});
        CHECK(!fs::exists(target, ec) || fs::is_empty(target, ec));
    }

    // 4. No source text -> NODATA:firewall-source-absent, never a pass.
    {
        const fs::path target = root / "no_source";
        const TransferReceipt receipt = transpile_cleanroom(ir, make_job(target), TranspileOptions{});
        CHECK_EQ(receipt.verdict, std::string("NODATA:firewall-source-absent"));
        CHECK(!receipt.plagiarism_40char_clean);
        CHECK(!fs::exists(target, ec) || fs::is_empty(target, ec));
    }

    // 5. Wrong synthesis -> RED:io-divergence, zero bytes written.
    {
        const fs::path target = root / "wrong";
        TranspileOptions options;
        options.firewall_source_text = kReferenceSource;
        options.hook = [](const KernelSpec& kernel) {
            const KernelFn good = synthesize_cpp23_lowering(kernel);
            return [good](const InputBuffer& in) {
                OutputBuffer out = good(in);
                if (!out.empty()) out.front() ^= 0x5a5a;
                return out;
            };
        };
        const TransferReceipt receipt = transpile_cleanroom(ir, make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("RED:io-divergence"));
        CHECK(receipt.plagiarism_40char_clean);
        CHECK(receipt.differential_cases >= 500);
        CHECK(receipt.exact_io_matches < receipt.differential_cases);
        CHECK(!fs::exists(target, ec) || fs::is_empty(target, ec));

        // A different verdict must change the receipt hash.
        TranspileOptions good_options;
        good_options.firewall_source_text = kReferenceSource;
        good_options.write_artifact = false;
        const TransferReceipt good =
            transpile_cleanroom(ir, make_job(root / "certified2"), good_options);
        CHECK_EQ(good.verdict, std::string("TRANSPILED_CERTIFIED"));
        CHECK(receipt.receipt_sha256 != good.receipt_sha256);
    }

    // 6. Unsupported target language is typed absence, not a certified receipt.
    {
        TranspileJob job = make_job(root / "target_lang");
        job.target_lang = "rust";
        TranspileOptions options;
        options.firewall_source_text = kReferenceSource;
        const TransferReceipt receipt = transpile_cleanroom(ir, job, options);
        CHECK_EQ(receipt.verdict, std::string("NODATA:target-lang-unsupported"));
        CHECK(!fs::exists(job.target_repo_root, ec) || fs::is_empty(job.target_repo_root, ec));
    }

    fs::remove_all(root, ec);
}

} // namespace

namespace {

/* Named probes for CW_31_15 registration. `45char_copy_and_quarantine` is the
 * plan's cut-wire name. */
void case_firewall_and_quarantine() {
    test_firewall();
    test_rights_and_extraction();
}

void case_differential_500() {
    test_spec_ir_roundtrip();
    test_differential_oracle();
}

void case_pipeline_receipt() { test_pipeline(); }

void run_all() {
    test_firewall();
    test_rights_and_extraction();
    test_spec_ir_roundtrip();
    test_differential_oracle();
    test_pipeline();
}

} // namespace

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            only = argv[++i];
        } else if (arg == "--help") {
            std::printf("usage: %s [--case 45char_copy_and_quarantine|differential_500|pipeline_receipt]\n",
                        argv[0]);
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (only.empty()) {
        run_all();
    } else if (only == "45char_copy_and_quarantine") {
        case_firewall_and_quarantine();
    } else if (only == "differential_500") {
        case_differential_500();
    } else if (only == "pipeline_receipt") {
        case_pipeline_receipt();
    } else {
        std::fprintf(stderr, "unknown case: %s\n", only.c_str());
        return 2;
    }

    if (failures != 0) {
        std::fprintf(stderr, "%d/%d checks failed\n", failures, checks);
        return 1;
    }
    std::printf("all %d checks passed\n", checks);
    return 0;
}
