// test_plan05_closure: Plan 05 closure evidence for two audited gaps.
//
//   (a) P05-THINK-CAP - the production synthesis decoder is no longer held to
//       a fixed 512-token think cap. The SAME candidate reasoning stream is
//       measured three ways: the production default (derive), an explicit
//       window (derive scales with it), and the retired 512 cap as a matched
//       control. The control must abort on the first chunk past 512 while the
//       production default accepts the whole stream; a small window can never
//       derive a budget larger than itself.
//   (b) P05-INPROC-LIBLLAMA - DlLlamaApi names where its symbols came from.
//       A dlopen'd bridge is DynamicLibrary, never InProcessLinked, and the
//       in-process probe agrees with it. Without libllama in the process the
//       probe stays a typed NODATA; it is never promoted by dlopen success.
#include "cyber/capability.hpp"
#include "cyber/fleet.hpp"
#include "cyber/llama_bridge.hpp"
#include "cyber/pipeline.hpp"

#include <cstddef>
#include <cstdlib>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

using cyber::capability::Capability;
using cyber::capability::CapabilityRegistry;
using cyber::capability::CapState;
using cyber::capability::build_default_registry;
using cyber::capability::frontier_canary_promoted;
using cyber::capability::run_frontier_canaries;
using cyber::control::BridgeCapabilities;
using cyber::control::BridgeExecutor;
using cyber::control::BridgeRequest;
using cyber::control::BridgeTier;
using cyber::control::DlLlamaApi;
using cyber::control::InProcessInferenceProbe;
using cyber::control::LlamaLinkMode;
using cyber::control::TierAProbeResult;
using cyber::control::in_process_inference_probe;
using cyber::control::libllama_linked_in_process;
using cyber::control::llama_link_mode_name;
using cyber::control::run_tier_a_probe;
using cyber::fleet::derive_max_think_tokens;
using cyber::fleet::kConservativeWindowTokens;
using cyber::iso::ReasoningChannel;
using cyber::pipeline::CandidateDecodeResult;
using cyber::pipeline::decode_candidate_stream;
using cyber::pipeline::SynthesisCandidateInput;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg) \
                      << "\n";                                                     \
            ++g_failed;                                                            \
            return false;                                                          \
        }                                                                          \
    } while (0)

constexpr const char* kAnswerBody = "int64_t total = a + b; return total;";

const Capability* find_cap(const CapabilityRegistry& registry, const std::string& id) {
    for (const auto& cap : registry.all()) {
        if (cap.id == id) return &cap;
    }
    return nullptr;
}

/* `reasoning_chunks` filler chunks between the open and close tags, so the FSM
 * ingests reasoning_chunks + 2 chunks in Stage 3A. */
SynthesisCandidateInput make_candidate(std::size_t reasoning_chunks) {
    SynthesisCandidateInput c;
    c.candidate_id      = "plan05_think_cap";
    c.reasoning_channel = ReasoningChannel::InlineThinkTags;
    c.think_tokens.push_back("<think>");
    for (std::size_t i = 0; i < reasoning_chunks; ++i) c.think_tokens.push_back("reasoning ");
    c.think_tokens.push_back("</think>");
    c.code_tokens.push_back(kAnswerBody);
    return c;
}

bool test_think_budget_derivation_is_window_bounded() {
    /* Exact documented values: ratio 0.5, floor min(window, 1024). */
    CHECK(derive_max_think_tokens(8192) == 4096,
          "8k window derives 4096, not the retired 512");
    CHECK(derive_max_think_tokens(kConservativeWindowTokens) == 16384,
          "the 32k conservative fallback derives 16384");
    CHECK(derive_max_think_tokens(0) == derive_max_think_tokens(kConservativeWindowTokens),
          "an unknown window uses the documented conservative fallback");
    CHECK(derive_max_think_tokens(4'000'000) == 2'000'000,
          "a 4M window derives 2M");
    CHECK(derive_max_think_tokens(512) == 512,
          "the budget never exceeds its own window");
    CHECK(derive_max_think_tokens(512, 0.05) == 512,
          "a tiny window keeps the whole window at the floor");
    CHECK(derive_max_think_tokens(8192) < derive_max_think_tokens(32768),
          "the budget grows monotonically with the window");
    return true;
}

bool test_think_cap_matched_control_on_production_decoder() {
    constexpr std::size_t kReasoningChunks = 2000;
    const std::size_t chunks = kReasoningChunks + 2;
    const SynthesisCandidateInput cand = make_candidate(kReasoningChunks);

    /* Production default: decode_candidate_stream(cand) - the exact call the
     * synthesis path makes when the config says "derive" (0). */
    const CandidateDecodeResult production = decode_candidate_stream(cand);
    CHECK(production.ok && !production.typed_nodata,
          "production default accepts a 2002-chunk reasoning stream [" +
              production.reason + "]");
    CHECK(production.think_tokens == chunks,
          "production default consumes every reasoning chunk");
    CHECK(production.code == kAnswerBody,
          "production default still yields the answer-stage body");

    /* Matched control: the retired fixed 512 cap on the identical stream. */
    const CandidateDecodeResult retired = decode_candidate_stream(cand, 512, 0);
    CHECK(!retired.ok, "the retired 512 cap aborts the same stream");
    CHECK(!retired.typed_nodata,
          "a budget abort is an FSM diagnostic, not a typed NODATA");
    CHECK(retired.reason == "Stage 3A exceeded max_think_tokens budget",
          "the control abort carries the documented diagnostic [" + retired.reason + "]");
    CHECK(retired.think_tokens == 513,
          "the control aborts on the first chunk past 512");
    CHECK(retired.code.empty(), "the control produces no answer-stage code");
    CHECK(production.ok != retired.ok,
          "the production default is measurably not the retired 512 cap");

    /* Explicit zero is the same as the default: no hidden second policy. */
    const CandidateDecodeResult explicit_zero = decode_candidate_stream(cand, 0, 0);
    CHECK(explicit_zero.ok == production.ok &&
              explicit_zero.think_tokens == production.think_tokens,
          "the default argument equals an explicit derive(0)");

    /* An 8k window derives 4096: the same stream passes, a longer one aborts
     * exactly one chunk past the derived budget. */
    const CandidateDecodeResult windowed = decode_candidate_stream(cand, 0, 8192);
    CHECK(windowed.ok, "an 8k window accepts the 2002-chunk stream");
    const SynthesisCandidateInput longer = make_candidate(5000);
    const CandidateDecodeResult longer_decoded = decode_candidate_stream(longer, 0, 8192);
    CHECK(!longer_decoded.ok, "an 8k window aborts a 5002-chunk stream");
    CHECK(longer_decoded.think_tokens == 4097,
          "the 8k window aborts at 4097, exactly past its derived 4096");

    /* A 512-token window can only derive 512: the budget tracks the window
     * down as well as up and is never larger than it. */
    const SynthesisCandidateInput small = make_candidate(400);
    CHECK(decode_candidate_stream(small, 0, 512).ok,
          "a 512 window accepts a 402-chunk stream");
    const SynthesisCandidateInput over = make_candidate(600);
    const CandidateDecodeResult over_decoded = decode_candidate_stream(over, 0, 512);
    CHECK(!over_decoded.ok && over_decoded.think_tokens == 513,
          "a 512 window aborts at 513");
    return true;
}

bool test_link_mode_names_the_symbol_source() {
    CHECK(std::string(llama_link_mode_name(LlamaLinkMode::Unloaded)) == "unloaded",
          "the unloaded mode has a stable name");
    CHECK(std::string(llama_link_mode_name(LlamaLinkMode::InProcessLinked)) ==
              "in-process-linked",
          "the linked mode has a stable name");
    CHECK(std::string(llama_link_mode_name(LlamaLinkMode::DynamicLibrary)) ==
              "dynamic-library",
          "the dlopen mode has a stable name");
    CHECK(std::string(llama_link_mode_name(LlamaLinkMode::Mock)) == "mock",
          "the mock mode has a stable name");

    DlLlamaApi fresh;
    CHECK(fresh.link_mode() == LlamaLinkMode::Unloaded,
          "a fresh bridge is unloaded");
    CHECK(!fresh.linked_in_process(),
          "a fresh bridge is never in-process linked");
    CHECK(fresh.error().rfind("NODATA:", 0) == 0,
          "a fresh bridge carries a typed NODATA");
    return true;
}

bool test_dlopen_bridge_is_never_in_process() {
    const InProcessInferenceProbe global = in_process_inference_probe();

    DlLlamaApi api;
    const bool loaded = api.load();
    if (!loaded) {
        CHECK(api.link_mode() == LlamaLinkMode::Unloaded,
              "a failed load leaves the bridge unloaded");
        CHECK(api.error().rfind("NODATA:libllama-unavailable:", 0) == 0,
              "a failed load is a typed NODATA [" + api.error() + "]");
        return true; /* NODATA: no libllama on this host - the rest is unmeasurable */
    }

    CHECK(api.link_mode() ==
              (global.linked ? LlamaLinkMode::InProcessLinked
                             : LlamaLinkMode::DynamicLibrary),
          "the link mode matches the process global scope");
    CHECK(api.linked_in_process() == global.linked,
          "linked_in_process() is exactly the global-scope fact");

    const InProcessInferenceProbe probed = in_process_inference_probe(&api);
    CHECK(probed.bridge_available, "a loaded bridge is reported available");
    CHECK(probed.bridge_required_symbol_count == 23,
          "all 23 required model-execution symbols are bound");
    CHECK(probed.linked == api.linked_in_process(),
          "the probe and the bridge agree on in-process linkage");
    CHECK(probed.linked == global.linked,
          "a dlopen'd bridge never changes the linkage verdict");
    CHECK(!probed.bridge_path.empty(), "the symbol source is reported");

    /* A tier-A resolution still carries the honest probe. */
    BridgeExecutor exec(&api);
    BridgeRequest req;
    req.preferred_tier = BridgeTier::TierAWhitebox;
    const BridgeCapabilities caps = exec.resolve(req);
    CHECK(caps.tier == BridgeTier::TierAWhitebox, "a loaded bridge resolves tier A");
    CHECK(caps.inproc_probe.linked == api.linked_in_process(),
          "tier-A capabilities carry the same linkage verdict");

    /* Moving the bridge moves the link mode; the moved-from object is empty. */
    DlLlamaApi moved(std::move(api));
    CHECK(moved.link_mode() != LlamaLinkMode::Unloaded,
          "a moved bridge keeps its link mode");
    CHECK(api.link_mode() == LlamaLinkMode::Unloaded,
          "the moved-from bridge is unloaded");
    moved.unload();
    CHECK(moved.link_mode() == LlamaLinkMode::Unloaded,
          "unload clears the link mode");
    return true;
}

bool test_partial_mock_table_fails_closed() {
    DlLlamaApi incomplete;
    DlLlamaApi target;
    CHECK(!target.install_mock_for_test(incomplete, "mock"),
          "an incomplete mock table is refused");
    CHECK(target.link_mode() == LlamaLinkMode::Unloaded,
          "a refused mock leaves the bridge unloaded");
    CHECK(target.error().rfind("NODATA:libllama-unavailable:", 0) == 0,
          "a refused mock is a typed NODATA [" + target.error() + "]");
    return true;
}

bool test_tier_a_probe_requires_real_model_decode() {
    const InProcessInferenceProbe global = in_process_inference_probe();
    CHECK(libllama_linked_in_process() == global.linked,
          "the pure linked-in-process fact matches the global-scope probe");

    /* Missing GGUF must fail closed with a typed NODATA, never a fabricated
     * pass or receipt. If libllama is loadable, load/context are not enough:
     * the probe requires the model file itself and a real decode. */
    const TierAProbeResult missing =
        run_tier_a_probe("/nonexistent/plan05/definitely-absent.gguf");
    CHECK(!missing.ok, "a missing GGUF never produces a tier-A pass");
    CHECK(!missing.model_loaded, "a missing GGUF never reports model_loaded");
    CHECK(missing.decode_rc != 0, "a missing GGUF never reports decode_rc=0");
    CHECK(missing.error.rfind("NODATA:", 0) == 0,
          "a failed tier-A probe carries a typed NODATA reason [" + missing.error + "]");
    CHECK(missing.evidence_payload().rfind("schema=cyber.tier_a_probe.v1", 0) == 0,
          "tier-A evidence payload names its schema");
    CHECK(missing.receipt_sha256().size() == 64,
          "tier-A evidence receipt is a 64-hex SHA-256");
    CHECK(missing.to_json().find("\"ok\":false") != std::string::npos,
          "tier-A JSON reports the honest failure");
    if (missing.loaded) {
        CHECK(missing.link_mode == "in-process-linked" ||
                  missing.link_mode == "dynamic-library",
              "a loaded tier-A probe names the real symbol source");
    }
    return true;
}

bool test_tier_a_canary_cut_wire_no_receipt_from_bad_model() {
    /* Cut-wire: an opt-in tier-A canary run against an unreadable GGUF must
     * not promote bridge.tier_a_libllama; the other 28 CPU canaries still
     * promote and the failed tier-A reason is typed NODATA. */
    const char* old = std::getenv("CYBER_LLAMA_CANARY_GGUF");
    const std::string saved = old != nullptr ? old : "";
    ::setenv("CYBER_LLAMA_CANARY_GGUF",
             "/nonexistent/plan05/tier-a-cut-wire.gguf", 1);
    const int promoted = run_frontier_canaries(true);
    if (old != nullptr) ::setenv("CYBER_LLAMA_CANARY_GGUF", saved.c_str(), 1);
    else ::unsetenv("CYBER_LLAMA_CANARY_GGUF");

    CHECK(promoted == 28,
          "bad tier-A model still promotes only the 28 CPU canaries");
    CHECK(!frontier_canary_promoted("bridge.tier_a_libllama"),
          "an unreadable GGUF never promotes bridge.tier_a_libllama");
    const CapabilityRegistry reg = build_default_registry();
    const Capability* cap = find_cap(reg, "bridge.tier_a_libllama");
    CHECK(cap != nullptr && cap->state == CapState::NoData,
          "failed tier-A canary stays honest NoData in the manifest");
    /* The typed reason is NODATA:tier-a-* when the bridge loaded but the model
     * failed, and NODATA:libllama-unavailable:* on a host without libllama.
     * Both are honest typed absences; a bare/promoted state is not. */
    CHECK(cap != nullptr && cap->nodata_reason.rfind("NODATA:", 0) == 0,
          "failed tier-A canary names a typed NODATA reason [" +
              (cap != nullptr ? cap->nodata_reason : std::string("missing")) + "]");
    return true;
}

} // namespace

int main() {
    const struct {
        const char* name;
        bool (*fn)();
    } cases[] = {
        {"think_budget_derivation_is_window_bounded",
         test_think_budget_derivation_is_window_bounded},
        {"think_cap_matched_control_on_production_decoder",
         test_think_cap_matched_control_on_production_decoder},
        {"link_mode_names_the_symbol_source", test_link_mode_names_the_symbol_source},
        {"dlopen_bridge_is_never_in_process", test_dlopen_bridge_is_never_in_process},
        {"partial_mock_table_fails_closed", test_partial_mock_table_fails_closed},
        {"tier_a_probe_requires_real_model_decode",
         test_tier_a_probe_requires_real_model_decode},
        {"tier_a_canary_cut_wire_no_receipt_from_bad_model",
         test_tier_a_canary_cut_wire_no_receipt_from_bad_model},
    };

    for (const auto& c : cases) {
        if (c.fn()) {
            ++g_passed;
            std::cout << "[PASS] " << c.name << "\n";
        } else {
            std::cout << "[FAIL] " << c.name << "\n";
        }
    }
    std::cout << "\n" << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
