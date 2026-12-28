/*
 * tests/test_cleanroom_transfer.cpp - W2-CLEAN (Plan 31 U37/W20, CW_31_15).
 *
 * Independent proof of the clean-room transfer gates:
 *   (a) the 40-char verbatim-run firewall: a 45-char copied line is rejected
 *       (pipeline verdict RED:cleanroom-40char-violation), a 39-char run is
 *       allowed, and renamed/restructured equivalent logic is allowed;
 *   (b) default-deny rights + the CopyleftGpl egress boundary: UnknownQuarantine
 *       and CopyleftGpl into a closed target are denied with zero bytes written,
 *       while OperatorOwned is allowed;
 *   (d) the differential I/O oracle end to end with 100 fuzz cases, asserting
 *       exact buffer parity (the target is an in-process lowering, so no
 *       external toolchain can be unavailable).
 */

#include "cyber/cleanroom_transfer.hpp"
#include "cyber/polyglot_synth.hpp"

#include "scratch_root.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

using namespace cyber::transfer;

namespace {

namespace fs = std::filesystem;

test_support::ScratchRoot g_scratch;

int failures = 0;
int checks = 0;

#define CHECK(cond)                                                             \
    do {                                                                        \
        ++checks;                                                               \
        if (!(cond)) {                                                          \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++failures;                                                         \
        }                                                                       \
    } while (0)

#define CHECK_EQ(a, b)                                                                 \
    do {                                                                               \
        ++checks;                                                                      \
        if ((a) != (b)) {                                                               \
            std::fprintf(stderr, "FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #a, #b); \
            ++failures;                                                                \
        }                                                                              \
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
    return g_scratch.path() / "w2_clean";
}

bool zero_bytes_written(const fs::path& target) {
    std::error_code ec;
    return !fs::exists(target, ec) || fs::is_empty(target, ec);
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

CleanRoomSpecIr make_ir(const KernelSpec& spec, std::string rights_class) {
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

TranspileJob make_job(const fs::path& target,
                      TargetRights target_rights = TargetRights::Closed) {
    TranspileJob job;
    job.source_repo_uid = "repo_test";
    job.source_commit = "c0ffee0123456789";
    job.source_symbol_uid = "cleanroom_kernel";
    job.source_lang = "python";
    job.target_lang = "cpp23";
    job.target_repo_root = target;
    job.clean_room_required = true;
    job.target_rights = target_rights;
    return job;
}

/* Structurally unlike reference: Python control flow, no C++ boilerplate. */
const char* kReferenceSource =
    "def cleanroom_kernel(values):\n"
    "    # behavioural contract only: same length, deterministic, wrapping int64\n"
    "    acc = 0\n"
    "    out = []\n"
    "    for item in values:\n"
    "        acc = (acc + item) & 0xFFFFFFFFFFFFFFFF\n"
    "        out.append(acc)\n"
    "    return sorted(out)\n";

/* Exactly 45 non-trivial characters. */
const char* kCopiedLine = "     total = sum(values) & 0xFFFFFFFFFFFFFFFF";

/* ------------------------------------------------------------------ */
/* (a) the 40-char firewall                                            */
/* ------------------------------------------------------------------ */
void test_firewall_exact_run() {
    const std::string copied_line = kCopiedLine;
    CHECK_EQ(copied_line.size(), std::size_t{45});

    const std::string source = std::string("def kernel(values):\n") +
                               "    # wrapping accumulation\n" + copied_line +
                               "\n    return [total, len(values)]\n";

    // 45-char verbatim copy -> caught, and the offending run is exactly 40.
    const std::string generated = std::string("// ported\n") + copied_line +
                                  "\nstd::vector<std::int64_t> k(const std::vector<std::int64_t>&);\n";
    std::string offending;
    CHECK(!passes_40char_cleanroom_firewall(source, generated, &offending));
    CHECK_EQ(offending.size(), std::size_t{40});
    CHECK(source.find(offending) != std::string::npos);
    CHECK(generated.find(offending) != std::string::npos);

    // 39-char run: allowed (same token, different neighbours on both sides).
    const std::string token39 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abc";
    CHECK_EQ(token39.size(), std::size_t{39});
    CHECK(passes_40char_cleanroom_firewall("x" + token39 + "y", "P" + token39 + "Q", nullptr));

    // Exactly 40 chars: rejected (the boundary is inclusive).
    const std::string token40 = token39 + "d";
    CHECK_EQ(token40.size(), std::size_t{40});
    CHECK(!passes_40char_cleanroom_firewall("x" + token40 + "y", "P" + token40 + "Q", nullptr));

    // Renamed / restructured equivalent logic: allowed.
    const KernelSpec spec = sample_spec();
    CHECK(passes_40char_cleanroom_firewall(kReferenceSource, render_cpp23_source(spec),
                                          nullptr));

    // Short inputs cannot carry a 40-char run; empty is trivially clean.
    const std::string thirty_nine(39, 'q');
    CHECK(passes_40char_cleanroom_firewall(thirty_nine, thirty_nine, nullptr));
    CHECK(passes_40char_cleanroom_firewall(std::string_view{}, std::string_view{}, nullptr));
}

void test_firewall_pipeline_verdict() {
    const KernelSpec spec = sample_spec();
    const CleanRoomSpecIr ir = make_ir(spec, "Permissive");
    const std::string rendered = render_cpp23_source(spec);
    const fs::path root = scratch_root() / "firewall";
    std::error_code ec;
    fs::remove_all(root, ec);

    // A >= 45-char non-trivial line taken verbatim from the generated artifact.
    const std::string copied =
        "std::vector<std::int64_t> cleanroom_kernel(const std::vector<std::int64_t>& in) {";
    CHECK(rendered.find(copied) != std::string::npos);
    CHECK(copied.size() >= 45);
    {
        const std::string source = std::string("def kernel(values):\n") +
                                   "    # unrelated framing\n" + copied + "\n";
        TranspileOptions options;
        options.firewall_source_text = source;
        const fs::path target = root / "copied";
        const TransferReceipt receipt = transpile_cleanroom(ir, make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("RED:cleanroom-40char-violation"));
        CHECK(receipt.rights_cleared);
        CHECK(!receipt.plagiarism_40char_clean);
        CHECK_EQ(receipt.differential_cases, std::uint32_t{0});
        CHECK(zero_bytes_written(target));
    }

    // A 39-char fragment from the artifact, with different flanks in the source:
    // no 40-char window can match, so the transfer is certified.
    {
        const std::size_t at = rendered.find("std::deque<std::size_t> dq;");
        CHECK(at != std::string::npos);
        const std::string token39 = rendered.substr(at, 39);
        CHECK_EQ(token39.size(), std::size_t{39});
        const std::string source = "prefix-" + token39 + "-suffix";
        TranspileOptions options;
        options.firewall_source_text = source;
        options.write_artifact = false;
        const TransferReceipt receipt =
            transpile_cleanroom(ir, make_job(root / "allowed"), options);
        CHECK_EQ(receipt.verdict, std::string("TRANSPILED_CERTIFIED"));
        CHECK(receipt.plagiarism_40char_clean);
    }

    fs::remove_all(root, ec);
}

/* ------------------------------------------------------------------ */
/* (b) default-deny rights + CopyleftGpl egress                        */
/* ------------------------------------------------------------------ */
void test_rights_gating() {
    // Direct gate truth table.
    CHECK(rights_gate_for_transfer("OperatorOwned").has_value());
    CHECK(rights_gate_for_transfer("OwnerAuthorized").has_value());
    CHECK(rights_gate_for_transfer("PermissiveOss").has_value());
    CHECK(!rights_gate_for_transfer("UnknownQuarantine").has_value());
    CHECK(!rights_gate_for_transfer("").has_value());
    CHECK(!rights_gate_for_transfer("Bogus").has_value());
    CHECK(!rights_gate_for_transfer("CopyleftGpl").has_value()); // closed target
    CHECK(rights_gate_for_transfer("CopyleftGpl", TargetRights::CopyleftGpl).has_value());
    CHECK_EQ(rights_gate_for_transfer("UnknownQuarantine").error(),
             std::string("NODATA:rights-denied"));
    CHECK_EQ(rights_gate_for_transfer("CopyleftGpl").error(),
             std::string("NODATA:rights-denied"));

    const KernelSpec spec = sample_spec();
    const fs::path root = scratch_root() / "rights";
    std::error_code ec;
    fs::remove_all(root, ec);

    TranspileOptions options;
    options.firewall_source_text = kReferenceSource;

    // UnknownQuarantine -> denied, zero bytes.
    {
        const fs::path target = root / "quarantine";
        const TransferReceipt receipt =
            transpile_cleanroom(make_ir(spec, "UnknownQuarantine"), make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("RED:rights-denied"));
        CHECK(!receipt.rights_cleared);
        CHECK_EQ(receipt.differential_cases, std::uint32_t{0});
        CHECK(zero_bytes_written(target));
    }

    // CopyleftGpl into a closed target -> denied, zero bytes.
    {
        const fs::path target = root / "gpl_closed";
        const TransferReceipt receipt =
            transpile_cleanroom(make_ir(spec, "CopyleftGpl"), make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("RED:rights-denied"));
        CHECK(!receipt.rights_cleared);
        CHECK_EQ(receipt.differential_cases, std::uint32_t{0});
        CHECK(zero_bytes_written(target));
    }

    // CopyleftGpl into a GPL target -> allowed (control: the refusal above is
    // the copyleft boundary, not a blanket deny).
    {
        TranspileOptions gpl_options = options;
        gpl_options.write_artifact = false;
        const TransferReceipt receipt = transpile_cleanroom(
            make_ir(spec, "CopyleftGpl"), make_job(root / "gpl_gpl", TargetRights::CopyleftGpl),
            gpl_options);
        CHECK_EQ(receipt.verdict, std::string("TRANSPILED_CERTIFIED"));
        CHECK(receipt.rights_cleared);
    }

    // OperatorOwned -> allowed and the artifact is written.
    {
        const fs::path target = root / "operator";
        const TransferReceipt receipt =
            transpile_cleanroom(make_ir(spec, "OperatorOwned"), make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("TRANSPILED_CERTIFIED"));
        CHECK(receipt.rights_cleared);
        CHECK(receipt.plagiarism_40char_clean);
        CHECK(fs::is_regular_file(target / "cleanroom_kernel.cpp", ec));
    }

    // An unparsable class is denied, never treated as permissive.
    {
        const fs::path target = root / "bogus";
        const TransferReceipt receipt =
            transpile_cleanroom(make_ir(spec, "TrustMe"), make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("RED:rights-denied"));
        CHECK(zero_bytes_written(target));
    }

    fs::remove_all(root, ec);
}

/* ------------------------------------------------------------------ */
/* (d) differential I/O oracle, 100 fuzz cases                         */
/* ------------------------------------------------------------------ */
void test_differential_100() {
    const KernelSpec spec = sample_spec();
    const KernelFn reference = reference_kernel(spec);
    const KernelFn synthesized = synthesize_cpp23_lowering(spec);

    constexpr std::uint32_t kFuzz = 100;
    constexpr std::uint64_t kSeed = 0x31C1EA4C0DEULL;
    const std::vector<InputBuffer> corpus = make_differential_corpus(spec, kFuzz, kSeed);
    // Boundary corpus (5 kinds x distinct lengths) + exactly 100 fuzz inputs.
    CHECK(corpus.size() > kFuzz);
    CHECK(make_differential_corpus(spec, kFuzz, kSeed) == corpus);

    const DifferentialReport report = run_differential_oracle(reference, synthesized, corpus);
    CHECK_EQ(report.cases, static_cast<std::uint32_t>(corpus.size()));
    CHECK(report.cases >= kFuzz);
    CHECK_EQ(report.exact_matches, report.cases);
    CHECK(report.all_match());
    CHECK(report.mismatches.empty());

    // Non-vacuity: a wrong lowering must diverge on the same 100-case corpus.
    const TargetSynthesisHook wrong_hook = [](const KernelSpec& kernel) {
        const KernelFn good = synthesize_cpp23_lowering(kernel);
        return [good](const InputBuffer& in) {
            OutputBuffer out = good(in);
            if (!out.empty()) {
                out.back() = static_cast<std::int64_t>(
                    static_cast<std::uint64_t>(out.back()) + 1u);
            }
            return out;
        };
    };
    const DifferentialReport wrong =
        run_differential_oracle(reference, wrong_hook(spec), corpus);
    CHECK(!wrong.all_match());
    CHECK(wrong.exact_matches < wrong.cases);

    // End to end through the pipeline with exactly 100 fuzz cases.
    const fs::path root = scratch_root() / "diff100";
    std::error_code ec;
    fs::remove_all(root, ec);
    TranspileOptions options;
    options.fuzz_cases = kFuzz;
    options.seed = kSeed;
    options.firewall_source_text = kReferenceSource;
    options.write_artifact = false;
    const TransferReceipt receipt =
        transpile_cleanroom(make_ir(spec, "Permissive"), make_job(root), options);
    CHECK_EQ(receipt.verdict, std::string("TRANSPILED_CERTIFIED"));
    CHECK(receipt.differential_cases >= kFuzz);
    CHECK_EQ(receipt.exact_io_matches, receipt.differential_cases);
    CHECK_EQ(receipt.receipt_sha256, compute_receipt_sha256(receipt));

    // The rendered artifact is real text the firewall can compare; the oracle's
    // target is in-process, so the toolchain is never "unavailable" here.
    CHECK(!render_cpp23_source(spec).empty());

    fs::remove_all(root, ec);
}

/* ------------------------------------------------------------------ */
/* (e) Plan 20 §6 port assumption ledger + oracle binding              */
/* ------------------------------------------------------------------ */
void test_port_assumption_ledger() {
    // Every modelled source language has at least one discharged row.
    for (const char* lang : {"python", "rust", "typescript", "csharp", "go", "cpp"}) {
        const auto rows = port_assumption_rows(lang);
        CHECK(!rows.empty());
        for (const auto& row : rows) {
            CHECK(!row.id.empty());
            CHECK(row.discharged);
        }
    }
    CHECK(port_assumption_rows("").empty());
    CHECK(port_assumption_rows("brainfuck").empty());

    const KernelSpec spec = sample_spec();
    const TranspileJob job = make_job(scratch_root() / "ledger");
    const PortAssumptionLedger ledger = build_port_assumption_ledger(job, spec);
    CHECK_EQ(ledger.state, std::string("OK:port-ledger"));
    CHECK_EQ(ledger.rows.size(), port_assumption_rows("python").size());
    CHECK_EQ(ledger.root_sha256.size(), std::size_t{64});
    CHECK(ledger.to_canonical_json().find("\"state\":\"OK:port-ledger\"") !=
          std::string::npos);

    // Deterministic root; a different assumption set is a different ledger.
    CHECK_EQ(build_port_assumption_ledger(job, spec).root_sha256, ledger.root_sha256);

    // A port with no assumption rows is typed absence, never a silent pass.
    TranspileJob unknown = job;
    unknown.source_lang = "brainfuck";
    CHECK_EQ(build_port_assumption_ledger(unknown, spec).state,
             std::string("NODATA:port-spec-missing"));

    // An undischarged caller assumption is a RED naming the row.
    PortAssumption extra;
    extra.id = "project-ptr-lifetime";
    extra.source_assumption = "a raw pointer outlives the call";
    extra.risk = "dangling reference";
    extra.discharge = "not discharged";
    extra.discharged = false;
    const PortAssumptionLedger red =
        build_port_assumption_ledger(job, spec, {extra});
    CHECK_EQ(red.state,
             std::string("RED:port-assumption-undischarged:project-ptr-lifetime"));
    CHECK(red.root_sha256 != ledger.root_sha256);
}

void test_port_oracle_binding() {
    const KernelSpec spec = sample_spec();
    const KernelFn reference = reference_kernel(spec);
    const KernelFn synthesized = synthesize_cpp23_lowering(spec);
    const std::vector<InputBuffer> corpus = make_differential_corpus(spec, 20, 7);
    const DifferentialReport report =
        run_differential_oracle(reference, synthesized, corpus);
    CHECK(report.all_match());

    const PortAssumptionLedger ledger =
        build_port_assumption_ledger(make_job(scratch_root() / "binding"), spec);
    CHECK_EQ(ledger.state, std::string("OK:port-ledger"));

    // Independent algorithm: the only kind that can certify.
    PortOracleBinding good = bind_port_oracle(
        ledger, PortOracleKind::IndependentAlgorithm, spec, report, corpus, synthesized);
    CHECK_EQ(good.state, std::string("PASS:independent-oracle"));
    CHECK_EQ(good.evidence_sha256.size(), std::size_t{64});
    CHECK_EQ(good.dispatch.state(), std::string("NODATA:not-an-avx2-port"));
    CHECK(!good.consistent);

    // A same-code twin is consistency only: it agrees exactly and still
    // cannot pass (CW_A20_ORACLE_SAME_CODE).
    const PortOracleBinding twin = bind_port_oracle(
        ledger, PortOracleKind::SameCodeScalarTwin, spec, report, corpus, synthesized);
    CHECK(twin.consistent);
    CHECK_EQ(twin.state, std::string("CONSISTENT-BUT-UNSOUND"));
    CHECK(twin.state.rfind("PASS:", 0) != 0);

    // A divergent twin is a real divergence.
    const KernelFn wrong = [reference](const InputBuffer& in) {
        OutputBuffer out = reference(in);
        if (!out.empty()) out.front() ^= 1;
        return out;
    };
    const DifferentialReport divergent =
        run_differential_oracle(reference, wrong, corpus);
    CHECK_EQ(bind_port_oracle(ledger, PortOracleKind::SameCodeScalarTwin, spec,
                              divergent, corpus, wrong)
                 .state,
             std::string("RED:io-divergence"));

    // No declared oracle is typed absence, never the built-in assumption.
    CHECK_EQ(bind_port_oracle(ledger, PortOracleKind::Unbound, spec, report, corpus,
                              synthesized)
                 .state,
             std::string("NODATA:oracle-unbound"));

    // External fixture: absent is NODATA; hand-computed cases must match.
    CHECK_EQ(bind_port_oracle(ledger, PortOracleKind::ExternalFixture, spec, report,
                              corpus, synthesized)
                 .state,
             std::string("NODATA:external-fixture-absent"));

    KernelSpec mixed;
    mixed.symbol = "golden_mixed";
    mixed.steps = {op(KernelOp::ScaleOffset, 3, 7), op(KernelOp::PrefixSum)};
    const KernelFn mixed_ref = reference_kernel(mixed);
    const DifferentialReport mixed_report =
        run_differential_oracle(mixed_ref, synthesize_cpp23_lowering(mixed),
                                make_differential_corpus(mixed, 10, 3));
    const PortAssumptionLedger mixed_ledger =
        build_port_assumption_ledger(make_job(scratch_root() / "binding2"), mixed);
    // Hand-computed: [1,2] -> scale [10,13] -> prefix [10,23].
    const std::vector<ExternalFixtureCase> fixture{
        {{1, 2}, {10, 23}},
        {{0}, {7}},
        {{-1}, {4}},
    };
    const PortOracleBinding ext = bind_port_oracle(
        mixed_ledger, PortOracleKind::ExternalFixture, mixed, mixed_report,
        make_differential_corpus(mixed, 10, 3), synthesize_cpp23_lowering(mixed),
        fixture);
    CHECK_EQ(ext.state, std::string("PASS:independent-oracle"));
    CHECK_EQ(ext.external_fixture_cases, std::uint32_t{3});
    CHECK_EQ(ext.external_fixture_matches, std::uint32_t{3});

    // A wrong hand-computed expectation is RED, never a tolerance.
    std::vector<ExternalFixtureCase> bad_fixture = fixture;
    bad_fixture[0].expected = {10, 24};
    CHECK_EQ(bind_port_oracle(mixed_ledger, PortOracleKind::ExternalFixture, mixed,
                              mixed_report, make_differential_corpus(mixed, 10, 3),
                              synthesize_cpp23_lowering(mixed), bad_fixture)
                 .state,
             std::string("RED:external-fixture-mismatch:2/3"));

    // Dispatch attestation: advertised AVX2 needs a host receipt, avx2_calls>0
    // and scalar_calls==0.
    PortDispatchAttestation dispatch;
    dispatch.advertised_avx2 = true;
    dispatch.avx2_calls = 3;
    dispatch.scalar_calls = 0;
    CHECK_EQ(dispatch.state(), std::string("RED:dispatch-unattested:no-host-receipt"));
    dispatch.host_receipt = "cpuid:xcr0:avx2";
    CHECK_EQ(dispatch.state(), std::string("ATTESTED:avx2-only"));
    dispatch.scalar_calls = 1;
    CHECK_EQ(dispatch.state(), std::string("RED:dispatch-unattested:scalar-calls"));
    dispatch.scalar_calls = 0;
    dispatch.avx2_calls = 0;
    CHECK_EQ(dispatch.state(), std::string("RED:dispatch-unattested:avx2-zero"));

    // A RED dispatch state blocks an otherwise-passing oracle.
    PortDispatchAttestation bad_dispatch;
    bad_dispatch.advertised_avx2 = true;
    const PortOracleBinding blocked = bind_port_oracle(
        ledger, PortOracleKind::IndependentAlgorithm, spec, report, corpus,
        synthesized, {}, bad_dispatch);
    CHECK_EQ(blocked.state, std::string("RED:dispatch-unattested:no-host-receipt"));
}

void test_port_pipeline_gates() {
    const KernelSpec spec = sample_spec();
    const CleanRoomSpecIr ir = make_ir(spec, "OperatorOwned");
    const fs::path root = scratch_root() / "port";
    std::error_code ec;
    fs::remove_all(root, ec);

    // Certified path carries the port provenance.
    {
        TranspileOptions options;
        options.firewall_source_text = kReferenceSource;
        options.write_artifact = false;
        const TransferReceipt receipt = transpile_cleanroom(ir, make_job(root / "ok"), options);
        CHECK_EQ(receipt.verdict, std::string("TRANSPILED_CERTIFIED"));
        CHECK_EQ(receipt.port_ledger_sha256.size(), std::size_t{64});
        CHECK_EQ(receipt.oracle_kind, std::string("independent-algorithm"));
        CHECK_EQ(receipt.oracle_state, std::string("PASS:independent-oracle"));
        CHECK_EQ(receipt.dispatch_state, std::string("NODATA:not-an-avx2-port"));
        CHECK_EQ(receipt.receipt_sha256, compute_receipt_sha256(receipt));

        // Any provenance field is covered by the seal.
        TransferReceipt tampered = receipt;
        tampered.oracle_state = "CONSISTENT-BUT-UNSOUND";
        CHECK(tampered.receipt_sha256 != compute_receipt_sha256(tampered));
    }

    // Unknown source language: NODATA:port-spec-missing, zero bytes.
    {
        TranspileJob job = make_job(root / "unknown_lang");
        job.source_lang = "brainfuck";
        TranspileOptions options;
        options.firewall_source_text = kReferenceSource;
        const TransferReceipt receipt = transpile_cleanroom(ir, job, options);
        CHECK_EQ(receipt.verdict, std::string("NODATA:port-spec-missing"));
        CHECK(receipt.rights_cleared);
        CHECK(!receipt.plagiarism_40char_clean);
        CHECK_EQ(receipt.differential_cases, std::uint32_t{0});
        CHECK(zero_bytes_written(job.target_repo_root));
    }

    // An undischarged assumption is RED before synthesis, zero bytes.
    {
        TranspileOptions options;
        options.firewall_source_text = kReferenceSource;
        PortAssumption extra;
        extra.id = "project-assumption";
        extra.source_assumption = "x";
        extra.risk = "y";
        extra.discharge = "z";
        extra.discharged = false;
        options.additional_port_assumptions = {extra};
        const fs::path target = root / "undischarged";
        const TransferReceipt receipt =
            transpile_cleanroom(ir, make_job(target), options);
        CHECK_EQ(receipt.verdict,
                 std::string("RED:port-assumption-undischarged:project-assumption"));
        CHECK_EQ(receipt.differential_cases, std::uint32_t{0});
        CHECK(zero_bytes_written(target));
    }

    // A same-code twin that agrees exactly is still refused.
    {
        TranspileOptions options;
        options.firewall_source_text = kReferenceSource;
        options.hook = [](const KernelSpec& kernel) { return reference_kernel(kernel); };
        options.oracle_kind = PortOracleKind::SameCodeScalarTwin;
        const fs::path target = root / "twin";
        const TransferReceipt receipt =
            transpile_cleanroom(ir, make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("CONSISTENT-BUT-UNSOUND"));
        CHECK_EQ(receipt.oracle_state, std::string("CONSISTENT-BUT-UNSOUND"));
        CHECK_EQ(receipt.exact_io_matches, receipt.differential_cases);
        CHECK(zero_bytes_written(target));
    }

    // A correct hook with no declared oracle is NODATA:oracle-unbound.
    {
        TranspileOptions options;
        options.firewall_source_text = kReferenceSource;
        options.hook = [](const KernelSpec& kernel) {
            return synthesize_cpp23_lowering(kernel);
        };
        const fs::path target = root / "unbound";
        const TransferReceipt receipt =
            transpile_cleanroom(ir, make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("NODATA:oracle-unbound"));
        CHECK(zero_bytes_written(target));
    }

    // Advertised AVX2 with no dispatch evidence is RED, zero bytes.
    {
        TranspileOptions options;
        options.firewall_source_text = kReferenceSource;
        options.dispatch.advertised_avx2 = true;
        const fs::path target = root / "dispatch";
        const TransferReceipt receipt =
            transpile_cleanroom(ir, make_job(target), options);
        CHECK_EQ(receipt.verdict, std::string("RED:dispatch-unattested:no-host-receipt"));
        CHECK(zero_bytes_written(target));
    }

    // The shipped production probe runs the real path and certifies.
    {
        const TransferReceipt probe = run_port_oracle_probe();
        CHECK_EQ(probe.verdict, std::string("TRANSPILED_CERTIFIED"));
        CHECK_EQ(probe.oracle_state, std::string("PASS:independent-oracle"));
        CHECK_EQ(probe.port_ledger_sha256.size(), std::size_t{64});
        CHECK_EQ(probe.receipt_sha256, compute_receipt_sha256(probe));
    }

    fs::remove_all(root, ec);
}

void run_all() {
    test_firewall_exact_run();
    test_firewall_pipeline_verdict();
    test_rights_gating();
    test_differential_100();
    test_port_assumption_ledger();
    test_port_oracle_binding();
    test_port_pipeline_gates();
}

} // namespace

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            only = argv[++i];
        } else if (arg == "--help") {
            std::printf("usage: %s [--case 45char_copy_and_quarantine|firewall_boundaries|"
                        "rights_copyleft|differential_100|port_oracle]\n",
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
        test_firewall_exact_run();
        test_firewall_pipeline_verdict();
    } else if (only == "firewall_boundaries") {
        test_firewall_exact_run();
    } else if (only == "rights_copyleft") {
        test_rights_gating();
    } else if (only == "differential_100") {
        test_differential_100();
    } else if (only == "port_oracle") {
        test_port_assumption_ledger();
        test_port_oracle_binding();
        test_port_pipeline_gates();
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
