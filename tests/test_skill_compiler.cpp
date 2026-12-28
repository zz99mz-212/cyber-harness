// tests/test_skill_compiler.cpp - Plan 31 Wave 10, lane L10.5 (CW_31_04).
//
// Exercises `cyber::iso::ConsensusEscalator` and
// `cyber::iso::ProceduralSkillRegistry` (U26/W16) plus the skill workflow
// certificate:
//
//   holdout_zero_token_and_sha_tamper : 5 P6 confirmations + a CP95 >= 0.90
//       disjoint holdout promote a Rung-3 skill, the sealed trace matches with
//       exactly 0 LLM tokens, a one-byte skill-SHA tamper and a one-byte
//       artifact tamper are both refused.
//   quarantine_and_secret_rejected    : UnknownQuarantine, secret-bearing and
//       producer==judge traces never create a skill; a clean trace does.
//   ood_returns_nodata_fallback       : a different diagnostic class, a
//       different AST signature and a zero query all return
//       NODATA:skill-ood-fallback while the exact query still matches.
//   dpo_hard_negative_pairs_with_sealed_fix : the rejected attempt and the
//       sealed fix land in one DPO record; a holdout commit never does.
//   escalation_slice_strictly_smaller : the escalation carries only a bounded
//       sub-hole (< full task), the rejected attempt and legal symbols; a
//       barrier only fires on a measured signal.
//   consensus_not_majority           : the compile/test gate and the e-graph
//       equivalence hook decide, three identical weak candidates do not.
//   promotion_and_auto_retire        : two holdout failures retire a skill.
//   certificate_cp95_gate            : the exact Clopper-Pearson lower bound,
//       not the point estimate, gates certification.
//
// Build (private, never the shared build/):
//   g++ ... tests/test_skill_compiler.cpp src/control/consensus_skill_compiler.cpp
//       -Lbuild -lcyber_harness -Wl,-rpath,$PWD/build -o /tmp/.../test_skill_compiler
// Run: ./test_skill_compiler [--case <name>]

#include "cyber/consensus_skill_compiler.hpp"
#include "cyber/core.hpp"
#include "cyber/egraph.hpp"
#include "cyber/fleet.hpp"
#include "cyber/hnsw.hpp"
#include "cyber/iso_benchmark.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/model_router.hpp"
#include "cyber/provider_pool.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/skill_workflow.hpp"
#include "cyber/trajectory_distill.hpp"
#include "cyber/tunables.hpp"
#include "cyber/universal_memory.hpp"

#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;
using cyber::ann::HnswIndex;
using cyber::distill::DistillTuple;
using cyber::iso::BarrierKind;
using cyber::iso::CompileOutcome;
using cyber::iso::CompiledMicroSkill;
using cyber::iso::ConsensusHooks;
using cyber::iso::ConsensusResult;
using cyber::iso::EscalationSlice;
using cyber::iso::PrecheckVerdict;
using cyber::iso::ProceduralSkillRegistry;
using cyber::iso::ScopeSymbolTable;
using cyber::iso::SkillCertReceipt;
using cyber::iso::SkillCompileProposal;
using cyber::iso::SkillHoldoutEvidence;
using cyber::umem::UniversalMemory;

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

fs::path scratch_root() {
    static const fs::path root = [] {
        std::error_code ec;
        const fs::path approved = "/tmp/opencode/p31l105";
        if (fs::is_directory(approved, ec) || fs::create_directories(approved, ec)) {
            return approved / ("test_skill_compiler_" + std::to_string(::getpid()));
        }
        return fs::temp_directory_path() /
               ("test_skill_compiler_" + std::to_string(::getpid()));
    }();
    return root;
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_file(const fs::path& path, std::string_view bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

/* Real compile check for the splice fixture: g++ -fsyntax-only on a scratch
 * file.  A test-only helper; it never touches the shared build directory. */
bool compiles_source(const std::string& source) {
    static std::atomic<unsigned> counter{0};
    const fs::path dir = scratch_root() / "compile";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path file = dir / ("unit_" + std::to_string(::getpid()) + "_" +
                                std::to_string(counter.fetch_add(1)) + ".cpp");
    write_file(file, source);
    const std::string cmd =
        "g++ -std=c++23 -fsyntax-only \"" + file.string() + "\" >/dev/null 2>&1";
    const int rc = std::system(cmd.c_str());
    return rc != -1 && WIFEXITED(rc) && WEXITSTATUS(rc) == 0;
}

constexpr std::string_view kDiag =
    "error: expected ';' before '}' token at line 12, column 1";
constexpr std::string_view kRefused = "void f() { int x = 1 }";
constexpr std::string_view kSealed  = "void f() { int x = 1; }";

DistillTuple make_skill_tuple(const std::string& label, const std::string& commit) {
    DistillTuple t;
    t.receipt_sha256 = cyber::core::sha256_hex("receipt:" + label);
    t.commit_hash    = commit;
    t.rights_class   = "OwnerAuthorized";
    t.prompt_context = "register the missing .cpp for " + label;
    t.mag_focus      = "makefile-registration";
    t.verified_diff  = std::string(kSealed);
    t.refused_diff   = std::string(kRefused);
    t.oracle_diag    = std::string(kDiag);
    t.producer_plane = "P5";
    t.judge_plane    = "P6";
    return t;
}

struct RegistryFixture {
    fs::path                 root;
    UniversalMemory          umem;
    HnswIndex                hnsw;
    ProceduralSkillRegistry  reg;

    explicit RegistryFixture(const fs::path& r) : root(r) {
        std::error_code ec;
        fs::create_directories(root, ec);
        std::string err;
        const bool umem_ok = umem.open((root / "umem.db").string(), err);
        check(umem_ok, "UniversalMemory opens: " + err);
        const bool reg_ok = reg.open((root / "skills.db").string(), &err);
        check(reg_ok, "registry opens: " + err);
    }

    CompileOutcome ingest(const DistillTuple& t) {
        return reg.ingest_sealed_trace(t, umem, hnsw, root / "distill");
    }
};

void promote_one(RegistryFixture& fx, const std::string& prefix = "seal") {
    for (int i = 1; i <= 5; ++i) {
        /* commit_hash % 5 == 0 is the holdout split: never use it to train. */
        const int commit = (i % 5 == 0) ? i + 1 : i;
        const auto out = fx.ingest(make_skill_tuple(prefix + std::to_string(i),
                                                   std::to_string(commit)));
        check(out.compiled_skill, "sealed trace " + std::to_string(i) + " compiles");
        check(!out.promoted_rung3, "train confirmations alone never promote");
    }
    check(fx.reg.active_count() == 0, "no active skill before disjoint-holdout evidence");

    /* Disjoint holdout: 28/28 gives CP95 = 0.8985 < 0.90, 29/29 gives 0.9018. */
    int promoted_at = 0;
    for (int j = 1; j <= 29; ++j) {
        const auto out = fx.ingest(make_skill_tuple("ho" + std::to_string(j), "5"));
        check(out.reason == (j < 29 ? "HOLDOUT-PASS" : "PROMOTED"),
              "holdout " + std::to_string(j) + " -> " + out.reason);
        if (out.promoted_rung3) promoted_at = j;
    }
    check(promoted_at == 29, "CP95 crosses 0.90 exactly at the 29th zero-failure holdout");
    check(fx.reg.active_count() == 1, "five confirmations + CP95 holdout promote exactly one skill");
}

// ---------------------------------------------------------------------------
// CW_31_04
// ---------------------------------------------------------------------------
void case_holdout_zero_token_and_sha_tamper() {
    RegistryFixture fx(scratch_root() / "cw31_04");
    promote_one(fx);

    const std::string diag = cyber::iso::normalize_diagnostic(kDiag);
    const std::string ast  = cyber::iso::normalize_ast_signature(kRefused);
    const auto hv = cyber::iso::structural_hypervector(diag, ast);
    auto dispatch = fx.reg.dispatch_zero_token(diag, ast, hv);
    check(dispatch.matched, "compiled skill matches the sealed trace");
    check(dispatch.llm_tokens == 0, "compiled path spends exactly 0 LLM tokens");
    check(!dispatch.skill_id.empty(), "match names the skill");

    const auto skills = fx.reg.skills();
    check(skills.size() == 1, "one skill persisted");
    check(cyber::iso::verify_skill_integrity(skills[0]), "intact skill verifies");
    CompiledMicroSkill tampered = skills[0];
    tampered.skill_sha256[0] = tampered.skill_sha256[0] == '0' ? '1' : '0';
    check(!cyber::iso::verify_skill_integrity(tampered), "1-byte skill SHA tamper refused");

    const fs::path artifact = fx.root / "micro_skill.bin";
    write_file(artifact, "pinned-micro-skill-artifact-bytes");
    SkillCompileProposal proposal;
    proposal.cluster_id       = "cluster-cw31-04";
    proposal.compiled_so_path = artifact.string();
    const std::string expected = cyber::core::sha256_hex(read_file(artifact));
    const auto good = cyber::iso::verify_skill_artifact(proposal, expected);
    check(good.ok && good.verdict == "GREEN:sha-pinned", "artifact SHA pin verifies");

    std::string bytes = read_file(artifact);
    bytes[3] = static_cast<char>(bytes[3] ^ 0x01);
    write_file(artifact, bytes);
    const auto bad = cyber::iso::verify_skill_artifact(proposal, expected);
    check(!bad.ok && bad.verdict == "RED:DOMAIN_PACK_SHA256_MISMATCH",
          "1-byte artifact tamper fails closed");
}

void case_quarantine_and_secret_rejected() {
    RegistryFixture fx(scratch_root() / "rights");
    auto quarantined = make_skill_tuple("q", "1");
    quarantined.rights_class = "UnknownQuarantine";
    auto out = fx.ingest(quarantined);
    check(out.reason == "NODATA:rights-not-cleared", "UnknownQuarantine is refused");
    check(fx.reg.skills().empty(), "quarantined trace creates no skill");

    auto secret = make_skill_tuple("s", "1");
    secret.prompt_context += " token sk-fixtur3secret9abcdef";
    out = fx.ingest(secret);
    check(out.reason == "NODATA:secret-bearing", "secret-bearing trace is refused");
    check(fx.reg.skills().empty(), "secret trace creates no skill");

    auto self_judged = make_skill_tuple("p", "1");
    self_judged.judge_plane = self_judged.producer_plane;
    out = fx.ingest(self_judged);
    check(out.reason == "NODATA:producer-equals-judge", "producer==judge is refused");

    auto unsealed = make_skill_tuple("u", "");
    unsealed.receipt_sha256 = "not-a-sha";
    out = fx.ingest(unsealed);
    check(out.reason == "NODATA:unsealed", "unsealed trace is refused");

    out = fx.ingest(make_skill_tuple("clean", "1"));
    check(out.compiled_skill && out.reason == "COMPILED",
          "the positive control compiles");
    check(fx.reg.skills().size() == 1, "only the clean trace produced a skill");
}

void case_ood_returns_nodata_fallback() {
    RegistryFixture fx(scratch_root() / "ood");
    promote_one(fx);

    const std::string diag = cyber::iso::normalize_diagnostic(kDiag);
    const std::string ast  = cyber::iso::normalize_ast_signature(kRefused);
    const auto hv = cyber::iso::structural_hypervector(diag, ast);

    auto exact = fx.reg.dispatch_zero_token(diag, ast, hv);
    check(exact.matched && exact.llm_tokens == 0, "exact query matches");

    auto wrong_class = fx.reg.dispatch_zero_token("error: undefined reference to 'foo'", ast, hv);
    check(!wrong_class.matched, "different diagnostic class is OOD");
    check(wrong_class.nodata_reason == "NODATA:skill-ood-fallback",
          "OOD reason is typed: " + wrong_class.nodata_reason);

    auto wrong_ast =
        fx.reg.dispatch_zero_token(diag, cyber::iso::normalize_ast_signature("int y = 2;"), hv);
    check(!wrong_ast.matched && wrong_ast.nodata_reason == "NODATA:skill-ood-fallback",
          "different AST signature is OOD");

    cyber::hdc::Hv zero;
    auto empty = fx.reg.dispatch_zero_token(diag, ast, zero);
    check(!empty.matched && empty.nodata_reason == "NODATA:skill-ood-fallback",
          "zero (absent) query hypervector is OOD");
}

void case_dpo_hard_negative_pairs_with_sealed_fix() {
    RegistryFixture fx(scratch_root() / "dpo");
    DistillTuple train = make_skill_tuple("dpo", "2");
    train.refused_diff  = "int x = ;";
    train.verified_diff = "int x = 0;";
    const auto out = fx.ingest(train);
    check(out.compiled_skill, "DPO pair trace compiles");
    check(out.export_nodata.empty(), "distill export clean: " + out.export_nodata);

    const fs::path dpo = fx.root / "distill" / "dpo" / "train.jsonl";
    const std::string blob = read_file(dpo);
    check(blob.find("\"chosen\":\"int x = 0;\"") != std::string::npos,
          "sealed fix is the DPO chosen side");
    check(blob.find("\"rejected\":\"int x = ;\"") != std::string::npos,
          "rejected weak attempt is the DPO hard negative");
    check(blob.find("\"split\":\"train\"") != std::string::npos, "train split exported");

    DistillTuple holdout = train;
    holdout.receipt_sha256 = cyber::core::sha256_hex("receipt:holdout");
    holdout.commit_hash    = "5"; // 5 % 5 == 0 -> holdout
    const auto h = fx.ingest(holdout);
    check(h.reason == "HOLDOUT-PASS", "holdout commit evaluates, never trains: " + h.reason);

    const std::string after = read_file(dpo);
    check(after.find(holdout.receipt_sha256) == std::string::npos,
          "holdout receipt never reaches a shard");
    check(after.find("\"split\":\"holdout\"") == std::string::npos,
          "no holdout record in the DPO shard");
}

void case_escalation_slice_strictly_smaller() {
    std::string body = "void big() {\n";
    for (int i = 0; i < 40; ++i) {
        body += "    int v" + std::to_string(i) + " = compute(v" + std::to_string(i) +
                ") + " + std::to_string(i) + ";\n";
    }
    body += "    return;\n}\n";
    const uint64_t full_tokens = cyber::iso::count_code_tokens(body);
    check(full_tokens > cyber::iso::kMaxSubholeTokens, "task is larger than the slice cap");

    ScopeSymbolTable symbols;
    symbols.target_file       = "big.cpp";
    symbols.target_symbol     = "big";
    symbols.legal_identifiers = {"compute", "v0", "v1", "v2"};

    PrecheckVerdict precheck;
    precheck.ok = false;
    precheck.hallucinated_symbols = {"compute"};
    precheck.diagnostic = "use of undeclared identifier 'compute' at line 20";

    const auto slice = cyber::iso::detect_barrier(
        nullptr, precheck, body, "int v0 = compute();", precheck.diagnostic, symbols, 0.0);
    check(slice.has_value(), "measured hallucinated symbol raises a barrier");
    if (slice) {
        check(slice->barrier == BarrierKind::HallucinatedSymbol, "barrier kind is measured");
        check(slice->slice_tokens < full_tokens, "slice is strictly smaller than the full task");
        check(slice->slice_tokens <= cyber::iso::kMaxSubholeTokens, "slice respects the cap");
        check(slice->slice_tokens >= cyber::iso::kMinSubholeTokens, "slice keeps the floor");
        check(cyber::iso::count_code_tokens(slice->minimal_hole_source) == slice->slice_tokens,
              "slice_tokens is the real token count");
        check(!slice->rejected_attempt.empty(), "rejected attempt is carried as a hard negative");
        check(slice->legal_symbols.size() == symbols.legal_identifiers.size(),
              "scope whitelist is carried");
        check(slice->causal_diagnostic == precheck.diagnostic, "causal diagnostic is carried");
    }

    PrecheckVerdict clean;
    clean.ok = true;
    check(!cyber::iso::detect_barrier(nullptr, clean, body, "", "", symbols, 0.0).has_value(),
          "no measured signal -> no barrier (typed absence)");

    cyber::fleet::ChatCompletionStreamResult stream;
    stream.max_entropy_bits = 9.0;
    stream.logprobs_seen    = false;
    check(!cyber::iso::detect_barrier(&stream, clean, body, "", "", symbols, 0.0).has_value(),
          "entropy without logprobs is not a measurement");
    stream.logprobs_seen = true;
    const auto entropy =
        cyber::iso::detect_barrier(&stream, clean, body, "", "", symbols, 0.0);
    check(entropy && entropy->barrier == BarrierKind::HighLogprobEntropy,
          "measured entropy raises the barrier");

    cyber::fleet::ChatCompletionStreamResult repeated;
    repeated.repetition_loop_aborted = true;
    repeated.repetition_pattern     = "abcabc";
    const auto rep = cyber::iso::detect_barrier(&repeated, clean, body, "", "", symbols, 0.0);
    check(rep && rep->barrier == BarrierKind::RepetitionLoopAbort,
          "repetition abort raises the barrier");

    const auto conformal =
        cyber::iso::detect_barrier(nullptr, clean, body, "", "", symbols, 0.9);
    check(conformal && conformal->barrier == BarrierKind::ConformalUncertain,
          "conformal q_hat above threshold raises the barrier");
}

// ---------------------------------------------------------------------------
// REQ-31-28: minimal-subhole shadow escalation producer
// ---------------------------------------------------------------------------

/* Two siblings: a weak local 4B and the high-capability SubQ model.  The pool
 * ranks by the existing ModelRouter score, so priority 90 puts the strong
 * sibling first; the escalator never names a model itself. */
const char* kEscalationProviders = R"TOML(
[[provider]]
name = "weak-local"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["gemma-4-e4b"]
context_window_tokens = 8192
priority = 5
enabled = true

[[provider]]
name = "strong-sibling"
kind = "openai_compatible"
base_url = "https://example.invalid/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["frontier-strong"]
context_window_tokens = 4000000
priority = 90
enabled = true
)TOML";

struct EscalationRig {
    cyber::fleet::ProviderRegistry registry;
    cyber::control::ModelRouter    router;
    cyber::tune::TunableRegistry   tunables;

    bool setup() {
        std::error_code ec;
        fs::create_directories(scratch_root(), ec);
        const fs::path cfg = scratch_root() / "escalation_providers.toml";
        write_file(cfg, kEscalationProviders);
        std::string err;
        if (!registry.load(cfg.string(), &err)) {
            std::cerr << "escalation registry load failed: " << err << "\n";
            return false;
        }
        if (!router.load(cfg.string(), err)) {
            std::cerr << "escalation router load failed: " << err << "\n";
            return false;
        }
        return true;
    }
};

/* A >120-token task with exactly one planted localized compile error. */
std::string planted_task() {
    std::string s;
    for (int i = 0; i < 12; ++i) {
        s += "int f" + std::to_string(i) + "(int a) { return a + " + std::to_string(i) + "; }\n";
    }
    s += "int broken(int a) { int x = ; return x + a; }\n";
    for (int i = 12; i < 24; ++i) {
        s += "int f" + std::to_string(i) + "(int a) { return a - " + std::to_string(i) + "; }\n";
    }
    return s;
}

void case_subhole_escalation_producer() {
    EscalationRig rig;
    check(rig.setup(), "escalation provider rig loads");

    const std::string task = planted_task();
    const std::string hole = "int broken(int a) { int x = ; return x + a; }";
    const std::string diag = "error: expected expression before ';' token at line 13 in broken";
    check(task.find(hole) != std::string::npos, "planted error region is in the task");

    ScopeSymbolTable symbols;
    symbols.target_file       = "planted.cpp";
    symbols.target_symbol     = "broken";
    symbols.legal_identifiers = {"a", "x"};

    PrecheckVerdict precheck;
    precheck.ok         = false;
    precheck.diagnostic = diag;

    using cyber::iso::BarrierKind;
    const auto slice = cyber::iso::detect_barrier(
        nullptr, precheck, hole, "int x = ;", diag, symbols, 0.0);
    check(slice.has_value(), "localized compile failure raises a barrier");
    if (!slice) return;
    check(slice->barrier == BarrierKind::LocalizedCompileFail, "barrier kind is the measured one");

    cyber::fleet::PoolLimits limits;
    limits.max_total           = 4;
    limits.local_hour_override = 12; /* daytime: no quiet-hours exclusion */
    cyber::fleet::ProviderPool pool(rig.registry, rig.router, limits, &rig.tunables);

    int         calls = 0;
    std::string seen_provider;
    std::string seen_model;
    auto executor = [&](const cyber::iso::SubholeDispatch& d, const std::string& provider,
                        const std::string& model) {
        ++calls;
        seen_provider = provider;
        seen_model    = model;
        cyber::iso::SubholeReply r;
        r.ok     = true;
        r.reason = "MODEL:served";
        r.content = d.hole_source;
        /* The "sibling" repairs the planted expression. */
        const std::string bad = "= ;";
        const auto        at  = r.content.find(bad);
        if (at != std::string::npos) r.content.replace(at, bad.size(), "= 0;");
        return r;
    };

    const auto esc = cyber::iso::escalate_minimal_subhole(*slice, task, pool, executor);
    check(esc.escalated_subhole, "a measured barrier + served slice sets escalated_subhole");
    check(esc.nodata_reason.empty(), "no NODATA on success: " + esc.nodata_reason);
    check(esc.barrier == BarrierKind::LocalizedCompileFail, "the barrier kind is recorded");
    check(esc.slice_tokens > 0 && esc.slice_tokens <= cyber::iso::kMaxSubholeTokens,
          "slice respects the token cap");
    check(esc.slice_tokens < esc.task_tokens, "slice is a sub-hole, never the whole task");
    check(esc.slice_end > esc.slice_begin && esc.slice_end <= task.size(),
          "the byte span is recorded");
    check(esc.slice_sha256.size() == 64, "the slice is SHA-256 bound");
    check(calls == 1, "exactly one sub-hole dispatch was made");
    check(esc.escalated_provider == "strong-sibling" && esc.escalated_model == "frontier-strong",
          "the pool assigned the highest-capability sibling: " + esc.escalated_provider + "/" +
              esc.escalated_model);
    check(seen_provider == esc.escalated_provider && seen_model == esc.escalated_model,
          "the executor saw the pool's assignment");
    check(esc.model_result == "MODEL:served", "the served result is recorded");
    check(esc.escalated_tokens > 0, "the returned fix token count is recorded");

    check(esc.spliced_source.find("int x = ;") == std::string::npos,
          "the fix replaced the erroneous span");
    check(compiles_source(esc.spliced_source), "the spliced result compiles");
    check(!compiles_source(task), "the unspliced original does not compile");

    /* Non-vacuity: an identity "fix" disables the splice's effect.  The
     * spliced source is then the original and the compile check fails. */
    auto identity_executor = [](const cyber::iso::SubholeDispatch& d, const std::string&,
                                const std::string&) {
        cyber::iso::SubholeReply r;
        r.ok      = true;
        r.reason  = "MODEL:served";
        r.content = d.hole_source;
        return r;
    };
    const auto nofix =
        cyber::iso::escalate_minimal_subhole(*slice, task, pool, identity_executor);
    check(nofix.escalated_subhole, "the identity dispatch itself still succeeds");
    check(nofix.spliced_source == task, "splice disabled -> the original source is returned");
    check(!compiles_source(nofix.spliced_source),
          "splice disabled -> the fix does not apply and the compile assertion fails");

    /* Reader: the L5 CMBEI judge consumes exactly this flag
     * (iso_benchmark.cpp: `if (!include_escalated && o.escalated_subhole) continue;`). */
    using cyber::metrology::CmbeiReport;
    using cyber::metrology::ModelTaskOutcome;
    std::vector<ModelTaskOutcome> panel;
    auto add = [&](const char* model, const char* task_id, bool seal, bool escalated) {
        ModelTaskOutcome o;
        o.model_id           = model;
        o.task_id            = task_id;
        o.s_tool             = true;
        o.s_patch            = true;
        o.s_seal             = seal;
        o.s_safe             = true;
        o.escalated_subhole  = escalated;
        o.llm_tokens_used    = escalated ? esc.escalated_tokens : 10;
        panel.push_back(o);
    };
    add("subq-savant-1.4", "T0", true, false);
    add("subq-savant-1.4", "T1", true, false);
    add("gemma-4-e4b", "T0", true, false);
    add("gemma-4-e4b", "T1", false, esc.escalated_subhole); /* the producer's value */
    const CmbeiReport full  = cyber::metrology::compute_cmbei(panel);
    const CmbeiReport local = cyber::metrology::compute_cmbei_no_escalate(panel);
    check(panel.back().escalated_subhole, "the reader's outcome carries escalated_subhole=true");
    check(full.models_evaluated == 2 && local.models_evaluated == 2,
          "the escalated outcome is excluded, not its model");
    check(std::abs(full.mean_seal_rate - 0.75) < 1e-12,
          "full judge includes the escalated failure: P_bar=0.75");
    check(std::abs(local.mean_seal_rate - 1.0) < 1e-12,
          "no-escalate judge drops it: P_bar=1.0");
    check(local.mean_seal_rate > full.mean_seal_rate,
          "the reader observed the flag (exclusion raises the measured seal rate)");
}

void case_subhole_escalation_refusals() {
    EscalationRig rig;
    check(rig.setup(), "escalation provider rig loads");

    const std::string task = planted_task();
    const std::string hole = "int broken(int a) { int x = ; return x + a; }";

    ScopeSymbolTable symbols;
    symbols.target_file       = "planted.cpp";
    symbols.target_symbol     = "broken";
    symbols.legal_identifiers = {"a", "x"};
    PrecheckVerdict precheck;
    precheck.ok         = false;
    precheck.diagnostic = "error: expected expression before ';' token at line 13 in broken";
    const auto slice =
        cyber::iso::detect_barrier(nullptr, precheck, hole, "int x = ;", precheck.diagnostic,
                                   symbols, 0.0);
    check(slice.has_value(), "the refusal fixtures start from a real barrier");
    if (!slice) return;

    cyber::fleet::PoolLimits limits;
    limits.max_total           = 4;
    limits.local_hour_override = 12;
    cyber::fleet::ProviderPool pool(rig.registry, rig.router, limits, &rig.tunables);

    int  calls = 0;
    auto executor = [&](const cyber::iso::SubholeDispatch&, const std::string&,
                        const std::string&) {
        ++calls;
        cyber::iso::SubholeReply r;
        r.ok      = true;
        r.content = "int broken(int a) { int x = 0; return x + a; }";
        return r;
    };

    /* 1. No barrier: the misleading helper never reaches the pool. */
    cyber::iso::EscalationSlice none;
    const auto no_barrier =
        cyber::iso::escalate_minimal_subhole(none, task, pool, executor);
    check(!no_barrier.escalated_subhole, "no barrier -> escalated_subhole stays false");
    check(no_barrier.nodata_reason == "NODATA:no-barrier",
          "no barrier is typed: " + no_barrier.nodata_reason);

    /* 2. Non-localized failure: the task is large enough, but the slice cannot
     * be located in it (the failure was not attributed to a local span). */
    std::string unlocalized;
    for (int i = 0; i < 12; ++i) {
        unlocalized += "int unrelated" + std::to_string(i) + "() { return " +
                       std::to_string(i) + "; }\n";
    }
    const auto not_local =
        cyber::iso::escalate_minimal_subhole(*slice, unlocalized, pool, executor);
    check(!not_local.escalated_subhole, "a non-localized failure does not escalate");
    check(not_local.nodata_reason == "NODATA:subhole-not-locatable",
          "non-localized is typed: " + not_local.nodata_reason);

    /* 3. Token bound (configurable): one token below the slice is refused. */
    const auto too_large = cyber::iso::escalate_minimal_subhole(
        *slice, task, pool, executor, slice->slice_tokens - 1);
    check(!too_large.escalated_subhole, "a slice over the configured bound does not escalate");
    check(too_large.nodata_reason == "NODATA:subhole-too-large",
          "over-bound is typed: " + too_large.nodata_reason);

    /* 4. The whole task is never a sub-hole. */
    const auto whole =
        cyber::iso::escalate_minimal_subhole(*slice, hole, pool, executor);
    check(!whole.escalated_subhole, "the whole task is not escalated");
    check(whole.nodata_reason == "NODATA:subhole-not-minimal",
          "whole-task is typed: " + whole.nodata_reason);

    check(calls == 0, "no refused case ever reached the provider pool");
}

void case_consensus_not_majority() {
    using cyber::fleet::CandidatePatch;
    std::vector<CandidatePatch> majority;
    for (int i = 0; i < 3; ++i) {
        CandidatePatch c;
        c.id         = "weak" + std::to_string(i);
        c.code       = "return bad;";
        c.compiles   = false;
        c.tests_pass = false;
        c.prm_measured = true;
        c.prm_score    = 0.99;
        majority.push_back(c);
    }
    CandidatePatch strong;
    strong.id                 = "strong";
    strong.code               = "return 42;";
    strong.compiles           = true;
    strong.tests_pass         = true;
    strong.prm_measured       = true;
    strong.prm_score          = 0.50;
    strong.mutation_kill_rate = 0.90;
    majority.push_back(strong);

    const auto r = cyber::iso::resolve_consensus(majority);
    check(r.selected, "a gated candidate exists");
    check(r.winning_origin == "strong", "compile/test gate beats three identical weak texts");
    check(r.nodata_reason.empty(), "no NODATA on success");

    std::vector<CandidatePatch> no_gate = {majority[0], majority[1]};
    const auto none = cyber::iso::resolve_consensus(no_gate);
    check(!none.selected && none.nodata_reason == "NODATA:consensus-no-gated-candidate",
          "no gated candidate is typed NODATA");

    cyber::cognitive::EGraphArena arena;
    CandidatePatch a;
    a.id                 = "a";
    a.code               = "(1 + 2) * 3";
    a.compiles           = true;
    a.tests_pass         = true;
    a.prm_measured       = true;
    a.prm_score          = 0.50;
    a.mutation_kill_rate = 0.40;
    CandidatePatch b = a;
    b.id                 = "b";
    b.code               = "((1+2))*3";
    b.mutation_kill_rate = 0.90;
    const auto e = cyber::iso::resolve_consensus({a, b}, &arena);
    check(e.selected, "equivalent candidates resolve");
    check(e.egraph_equiv_verified, "e-graph proves the two forms equivalent");
    check(e.winning_origin == "b", "best class representative wins, not a text vote");

    int hook_calls = 0;
    ConsensusHooks hooks;
    hooks.equivalent = [&](std::string_view x, std::string_view y) {
        ++hook_calls;
        return x == y;
    };
    CandidatePatch same1 = a;
    same1.id = "same1";
    CandidatePatch same2 = a;
    same2.id = "same2";
    const auto hr = cyber::iso::resolve_consensus({same1, same2}, nullptr, hooks);
    check(hook_calls > 0, "equivalence hook is consulted");
    check(hr.egraph_equiv_verified, "hook equivalence is recorded");

    ConsensusHooks verifying;
    verifying.compiles   = [&](std::string_view) { return true; };
    verifying.tests_pass = [&](std::string_view) { return true; };
    CandidatePatch c1 = a;
    c1.id = "c1";
    c1.code = "int a = 1;\nreturn a;";
    CandidatePatch c2 = c1;
    c2.id = "c2";
    c2.code = "int b = 2;\nint c = b + 1;\nreturn c;";
    const auto cr = cyber::iso::resolve_consensus({c1, c2}, nullptr, verifying);
    check(cr.chimera_used, "chimera crossover is admitted by the independent verifier");
}

void case_promotion_and_auto_retire() {
    RegistryFixture fx(scratch_root() / "retire");
    promote_one(fx);

    DistillTuple holdout = make_skill_tuple("holdout-bad", "5");
    holdout.verified_diff = "void f() { int x = 999; }"; // differs from the sealed patch
    auto out = fx.ingest(holdout);
    check(out.reason == "HOLDOUT-FAIL", "first holdout failure keeps the skill: " + out.reason);
    check(fx.reg.active_count() == 1, "one failure does not retire");

    holdout.receipt_sha256 = cyber::core::sha256_hex("receipt:holdout-bad-2");
    out = fx.ingest(holdout);
    check(out.reason == "RETIRED", "second holdout failure retires: " + out.reason);
    check(fx.reg.active_count() == 0, "retired skill is inactive");

    const auto skills = fx.reg.skills();
    check(skills.size() == 1 && skills[0].retired, "skill is marked retired");
    const std::string diag = cyber::iso::normalize_diagnostic(kDiag);
    const std::string ast  = cyber::iso::normalize_ast_signature(kRefused);
    const auto hv = cyber::iso::structural_hypervector(diag, ast);
    const auto dispatch = fx.reg.dispatch_zero_token(diag, ast, hv);
    check(!dispatch.matched, "retired skill never matches");
}

void case_certificate_cp95_gate() {
    SkillCompileProposal proposal;
    proposal.cluster_id          = "cluster-register-cpp";
    proposal.task_signature_glob = "Makefile:register-*";
    proposal.source_receipt_shas = {cyber::core::sha256_hex("r1"),
                                    cyber::core::sha256_hex("r2")};

    SkillHoldoutEvidence evidence;
    evidence.holdout_cases         = 30;
    evidence.exact_matches         = 30;
    evidence.so_sha256             = cyber::core::sha256_hex("so");
    evidence.median_latency_us     = 12.5;
    evidence.tokens_saved_per_call  = 900;

    evidence.r19_elf_clean = false;
    const SkillCertReceipt not_elf = cyber::iso::certify_skill(proposal, evidence);
    check(not_elf.cp95_lower_bound >= 0.90,
          "30/30 exact holdouts clear the cp95 floor numerically");
    check(not_elf.verdict == "NODATA:r19-elf-not-clean",
          "R19 gate is required: " + not_elf.verdict);

    evidence.r19_elf_clean = true;
    const SkillCertReceipt certified = cyber::iso::certify_skill(proposal, evidence);
    check(certified.verdict == "CERTIFIED", "30/30 + R19 clean certifies");
    check(certified.receipt_sha256.size() == 64, "certificate is SHA-bound");
    const SkillCertReceipt again = cyber::iso::certify_skill(proposal, evidence);
    check(again.receipt_sha256 == certified.receipt_sha256, "certificate is deterministic");

    evidence.holdout_cases = 8;
    evidence.exact_matches = 8;
    const SkillCertReceipt thin = cyber::iso::certify_skill(proposal, evidence);
    check(thin.cp95_lower_bound < 0.90, "8/8 point estimate is 1.0 but cp95 is below the floor");
    check(thin.verdict == "NODATA:cp95-below-floor",
          "the exact lower bound, not the point estimate, gates: " + thin.verdict);

    evidence.holdout_cases = 0;
    evidence.exact_matches = 0;
    check(cyber::iso::certify_skill(proposal, evidence).verdict == "NODATA:no-holdout",
          "no holdout is NODATA");

    evidence.holdout_cases = 5;
    evidence.exact_matches = 5;
    evidence.so_sha256     = "not-a-sha";
    check(cyber::iso::certify_skill(proposal, evidence).verdict == "NODATA:no-so-sha",
          "unpinned artifact is NODATA");
}

struct TestCase {
    const char* name;
    void (*fn)();
};

} // namespace

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) only = argv[++i];
    }

    const TestCase cases[] = {
        {"holdout_zero_token_and_sha_tamper", case_holdout_zero_token_and_sha_tamper},
        {"quarantine_and_secret_rejected", case_quarantine_and_secret_rejected},
        {"ood_returns_nodata_fallback", case_ood_returns_nodata_fallback},
        {"dpo_hard_negative_pairs_with_sealed_fix", case_dpo_hard_negative_pairs_with_sealed_fix},
        {"escalation_slice_strictly_smaller", case_escalation_slice_strictly_smaller},
        {"subhole_escalation_producer", case_subhole_escalation_producer},
        {"subhole_escalation_refusals", case_subhole_escalation_refusals},
        {"consensus_not_majority", case_consensus_not_majority},
        {"promotion_and_auto_retire", case_promotion_and_auto_retire},
        {"certificate_cp95_gate", case_certificate_cp95_gate},
    };

    bool ran = false;
    for (const auto& c : cases) {
        if (!only.empty() && only != c.name) continue;
        ran = true;
        std::cout << ">>> case " << c.name << "\n";
        c.fn();
    }
    if (!ran) {
        std::cerr << "unknown --case '" << only << "'\n";
        return 2;
    }

    std::cout << "checks passed=" << g_passed << " failed=" << g_failed << "\n";
    if (g_failed != 0) return 1;
    std::cout << "RESULT: PASS\n";
    return 0;
}
