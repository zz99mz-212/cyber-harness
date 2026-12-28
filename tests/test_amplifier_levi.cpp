// test_amplifier_levi: Plan 31 §5.1 seams #2/#4 (C02).
//
//   (a) TwoStageDecoderFSM parameterized by ReasoningChannel. A non-reasoning
//       model (ReasoningChannel::None) starts in the answer stage and is never
//       aborted for a missing closing think tag; InlineThinkTags splits
//       think.../answer; SeparateField consumes the reasoning field. The
//       LEGACY boolean constructor still aborts on a missing tag, so the fix
//       is proven non-vacuous.
//   (b) AdaEditSelector::select_format(DispatchContract): a low-capability
//       contract (hole ~180) forces AST-hole micro-fills for a 450-token
//       target while a frontier contract (~760) widens; with no contract the
//       static 300-token threshold still decides (legacy behaviour).
//   (c) The Tessera-Code 4-tier fuzzy seeker: trailing whitespace / leading
//       whitespace / smart quotes match at tiers 2/3/4 and an absent pattern
//       is a typed nullopt (no false match).
//   (d) ContextBudget::assemble uses the BrainFog hot/warm/cold partition of
//       the model window (8k vs 262k), and pinned facts always survive and
//       are reported in cold with citations when the budget is exceeded.
#include "cyber/fleet.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/pipeline.hpp"
#include "cyber/universal_ir.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

using cyber::fleet::AdaEditFormat;
using cyber::fleet::AdaEditSelector;
using cyber::fleet::ContextBudget;
using cyber::fleet::ContextMessage;
using cyber::fleet::ContextRole;
using cyber::fleet::DecoderStage;
using cyber::fleet::TwoStageDecoderFSM;
using cyber::iso::DispatchContract;
using cyber::iso::EditMode;
using cyber::iso::ReasoningChannel;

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

const char kOpenTag[]  = { '<', 't', 'h', 'i', 'n', 'k', '>', '\0' };
const char kCloseTag[] = { '<', '/', 't', 'h', 'i', 'n', 'k', '>', '\0' };

/* CYBER_LMSTUDIO_HOUR restored on scope exit. */
struct HourEnvGuard {
    bool        had = false;
    std::string saved;
    HourEnvGuard() {
        if (const char* v = std::getenv(cyber::fleet::kLocalHourOverrideEnv)) {
            had   = true;
            saved = v;
        }
    }
    ~HourEnvGuard() {
        if (had) {
            (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, saved.c_str(), 1);
        } else {
            (void)::unsetenv(cyber::fleet::kLocalHourOverrideEnv);
        }
    }
};

// ---------------------------------------------------------------------------
// (e) Sleep-zone ranking: the documented hour override is honored and the
//     amplifier carries the typed reason instead of a bare bool.
// ---------------------------------------------------------------------------

bool test_sleep_zone_env_and_typed_reason() {
    using cyber::fleet::LeviFleetRouter;
    using cyber::fleet::RouteCandidate;
    using cyber::fleet::RoutingContext;
    using cyber::fleet::RoutingDecision;

    const std::vector<RouteCandidate> candidates = {
        {"local-gpu", true, true, 9, 10},
        {"frontier", false, true, 5, 10},
    };
    RoutingContext ctx;
    ctx.local_hour_24    = -1; // nothing injected: env, then the real clock
    ctx.gpu_temp_celsius = 40.0;

    HourEnvGuard env;
    (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, "22", 1);
    CHECK(LeviFleetRouter::is_quiet_or_hot(-1, 40.0), "22:00 from the env override is quiet");
    RoutingDecision dec = LeviFleetRouter::route(candidates, ctx);
    CHECK(dec.quiet_or_thermal_blocked_gpu, "22:00 blocks the GPU lane");
    CHECK(dec.lane == "FRONTIER_10", "22:00 does not pick the GPU local lane");
    CHECK(dec.reason == cyber::fleet::lmstudio_sleep_zone_reason(22),
          "the amplifier carries the typed reason, got: " + dec.reason);
    /* An explicitly injected hour always wins over the env override. */
    CHECK(!LeviFleetRouter::is_quiet_or_hot(14, 40.0), "injected 14 wins over env 22");

    (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, "14", 1);
    CHECK(!LeviFleetRouter::is_quiet_or_hot(-1, 40.0), "14:00 from the env override is awake");
    dec = LeviFleetRouter::route(candidates, ctx);
    CHECK(!dec.quiet_or_thermal_blocked_gpu, "14:00 leaves the guard open");
    CHECK(dec.lane == "LOCAL_90", "14:00 picks the local lane");
    CHECK(dec.reason == "Local 90% Wilson-LB winner", "awake reason is unchanged");

    /* No override at all: the real clock decides.  Assert against the shared
     * resolver, never a hardcoded hour. */
    (void)::unsetenv(cyber::fleet::kLocalHourOverrideEnv);
    const int  real_hour = cyber::fleet::resolve_lmstudio_local_hour(-1);
    const bool quiet     = cyber::fleet::quiet_hours_at(real_hour);
    CHECK(LeviFleetRouter::is_quiet_or_hot(-1, 40.0) == quiet,
          "unset override uses the real clock");
    dec = LeviFleetRouter::route(candidates, ctx);
    CHECK(dec.reason == (quiet ? cyber::fleet::lmstudio_sleep_zone_reason(real_hour)
                               : std::string("Local 90% Wilson-LB winner")),
          "real-clock reason matches the resolved hour, got: " + dec.reason);
    return true;
}

// ---------------------------------------------------------------------------
// (a) TwoStageDecoderFSM parameterized by ReasoningChannel
// ---------------------------------------------------------------------------

bool test_decoder_none_starts_in_answer_stage() {
    TwoStageDecoderFSM fsm(2, ReasoningChannel::None); // 2-token think budget
    CHECK(fsm.stage() == DecoderStage::STAGE_3B_CFG_LOCKED,
          "ReasoningChannel::None starts in the answer stage");
    CHECK(!fsm.close_think_tag_required(), "None never requires a closing think tag");

    // A non-reasoning model emits only answer content. With a think budget of
    // 2 this would abort the legacy FSM after the third token; the None
    // channel never enters the reasoning stage at all.
    for (int i = 0; i < 5; ++i) {
        auto r = fsm.ingest_token("int x = " + std::to_string(i) + ";");
        CHECK(r.accepted, "None-channel answer token accepted");
        CHECK(r.stage == DecoderStage::STAGE_3B_CFG_LOCKED, "None stays in the answer stage");
    }
    std::string err;
    CHECK(fsm.finalize_and_validate_ast_hole(&err),
          "None-channel answer finalizes without a think tag: " + err);
    CHECK(fsm.stage() == DecoderStage::COMPLETED, "None-channel finalize completes");
    return true;
}

bool test_decoder_inline_tags_split() {
    TwoStageDecoderFSM fsm(64, ReasoningChannel::InlineThinkTags);
    CHECK(fsm.stage() == DecoderStage::STAGE_3A_UNCONSTRAINED_THINK,
          "InlineThinkTags starts in the reasoning stage");

    auto r1 = fsm.ingest_token(std::string("plan: ") + kOpenTag + "clamp the value");
    CHECK(r1.accepted && r1.stage == DecoderStage::STAGE_3A_UNCONSTRAINED_THINK,
          "reasoning token stays unconstrained in stage 3A");
    CHECK(!r1.grammar_mask_active, "stage 3A is unconstrained");

    auto r2 = fsm.ingest_token(std::string(kCloseTag) + "int x = 1;");
    CHECK(r2.accepted && r2.stage == DecoderStage::STAGE_3B_CFG_LOCKED,
          "closing tag transitions to the answer stage");
    CHECK(fsm.stage_3a_was_unconstrained(), "stage 3A reasoning was proven first");
    CHECK(fsm.think_buffer().find("clamp the value") != std::string::npos,
          "reasoning buffer carries the think body");
    CHECK(fsm.code_buffer() == "int x = 1;",
          "trailing code after the closing tag is preserved in the answer buffer");

    std::string err;
    CHECK(fsm.finalize_and_validate_ast_hole(&err), "inline think reply finalizes: " + err);
    return true;
}

bool test_decoder_unterminated_think_is_typed_nodata() {
    TwoStageDecoderFSM fsm(64, ReasoningChannel::InlineThinkTags);
    auto r = fsm.ingest_token(std::string("plan ") + kOpenTag + "clamp the value");
    CHECK(r.accepted && r.stage == DecoderStage::STAGE_3A_UNCONSTRAINED_THINK,
          "an opened think block stays in stage 3A");

    std::string err;
    CHECK(!fsm.finalize_and_validate_ast_hole(&err),
          "an unterminated think block is never a silent success");
    CHECK(err.rfind("NODATA:", 0) == 0,
          "an unterminated think block is typed NODATA, got: " + err);
    CHECK(fsm.stage() != DecoderStage::ERROR_ABORT,
          "an unterminated think block is a typed refusal, not a hard abort");
    CHECK(fsm.stage() == DecoderStage::STAGE_3A_UNCONSTRAINED_THINK,
          "the stage stays in 3A so the caller can report the NODATA");
    return true;
}

bool test_decoder_separate_field() {
    TwoStageDecoderFSM fsm(64, ReasoningChannel::SeparateField);
    CHECK(fsm.stage() == DecoderStage::STAGE_3B_CFG_LOCKED,
          "SeparateField starts in the answer stage (no inline tag expected)");
    CHECK(!fsm.close_think_tag_required(), "SeparateField never requires an inline tag");

    auto rr = fsm.ingest_reasoning("step 1: parse; step 2: clamp");
    CHECK(rr.accepted, "separate reasoning field is consumed");
    CHECK(fsm.think_buffer() == "step 1: parse; step 2: clamp",
          "reasoning field lands in the reasoning buffer");

    auto ra = fsm.ingest_token("int y = 2;");
    CHECK(ra.accepted && ra.stage == DecoderStage::STAGE_3B_CFG_LOCKED,
          "answer token accepted independently of the reasoning field");

    std::string err;
    CHECK(fsm.finalize_and_validate_ast_hole(&err), "separate-field reply finalizes: " + err);

    // No separate field on a None channel: typed no-op, never an abort.
    TwoStageDecoderFSM none(8, ReasoningChannel::None);
    auto no = none.ingest_reasoning("ignored");
    CHECK(!no.accepted && none.stage() == DecoderStage::STAGE_3B_CFG_LOCKED,
          "ingest_reasoning is a typed no-op on a channel without a separate field");
    return true;
}

bool test_decoder_legacy_fixture_still_aborts() {
    // Non-vacuity: the LEGACY boolean constructor (expect_think_tags=true) must
    // still abort a reply that never emits a closing tag.
    TwoStageDecoderFSM legacy(2, true);
    CHECK(legacy.stage() == DecoderStage::STAGE_3A_UNCONSTRAINED_THINK,
          "legacy constructor starts in stage 3A");
    legacy.ingest_token("plain answer");
    legacy.ingest_token("more answer");
    auto r = legacy.ingest_token("third answer");
    CHECK(!r.accepted && legacy.stage() == DecoderStage::ERROR_ABORT,
          "legacy fixture aborts after exceeding the think budget without a tag");

    // And a fresh legacy FSM refuses to finalize: stage 3A was never proven.
    TwoStageDecoderFSM legacy2(8, true);
    std::string err;
    CHECK(!legacy2.finalize_and_validate_ast_hole(&err),
          "legacy finalize refuses an unproven stage 3A");
    CHECK(legacy2.stage() == DecoderStage::ERROR_ABORT, "legacy finalize aborts");

    // The old `expect_think_tags=false` spelling keeps its meaning: no tags.
    TwoStageDecoderFSM no_tags(8, false);
    CHECK(no_tags.stage() == DecoderStage::STAGE_3B_CFG_LOCKED,
          "legacy expect_think_tags=false starts in the answer stage");
    return true;
}

// ---------------------------------------------------------------------------
// (b) AdaEditSelector::select_format(DispatchContract)
// ---------------------------------------------------------------------------

std::string unit_of_tokens(size_t count) {
    std::string code;
    for (size_t i = 0; i < count; ++i) code += "x ";
    return code;
}

DispatchContract low_contract() {
    DispatchContract c;
    c.provider = "local";
    c.model = "gemma-4-e4b";
    c.capability_lcb = 0.35;
    c.max_hole_tokens = 180;
    c.edit_mode = EditMode::AstHoleMicroFill;
    return c;
}

DispatchContract frontier_contract() {
    DispatchContract c;
    c.provider = "subq";
    c.model = "subq-savant-1.4";
    c.capability_lcb = 0.85;
    c.max_hole_tokens = 760;
    c.edit_mode = EditMode::AnchoredBlockPatch;
    return c;
}

bool test_ada_selector_contract_overrides_static_threshold() {
    const std::string target = unit_of_tokens(450);
    const size_t measured = AdaEditSelector::estimate_tokens(target);
    CHECK(measured == 450, "fixture is exactly 450 estimated tokens");

    // Legacy (no contract): the static 300-token threshold decides.
    auto legacy = AdaEditSelector::select_format(target);
    CHECK(legacy.format == AdaEditFormat::AST_BLOCK_DIFF,
          "450-token target with no contract keeps legacy AST_BLOCK_DIFF");

    // Low capability, hole cap 180 < 450: must decompose into micro-fills.
    auto low = AdaEditSelector::select_format(target, low_contract());
    CHECK(low.format == AdaEditFormat::AST_HOLE_MICRO_FILL,
          "low-capability contract picks AST_HOLE_MICRO_FILL for a 450-token target");

    // Frontier capability, hole cap 760 >= 450: widens instead.
    auto frontier = AdaEditSelector::select_format(target, frontier_contract());
    CHECK(frontier.format == AdaEditFormat::ANCHORED_BLOCK_PATCH,
          "frontier contract picks a wider mode for the same 450-token target");
    CHECK(frontier.format != low.format, "window of 450 tokens: contract, not size, decides");

    // A 250-token target would be WHOLE_UNIT_REWRITE under the static rule;
    // the frontier contract still widens it, proving the threshold is gone.
    const std::string small = unit_of_tokens(250);
    CHECK(AdaEditSelector::select_format(small).format == AdaEditFormat::WHOLE_UNIT_REWRITE,
          "250-token target with no contract keeps legacy WHOLE_UNIT_REWRITE");
    CHECK(AdaEditSelector::select_format(small, frontier_contract()).format ==
              AdaEditFormat::ANCHORED_BLOCK_PATCH,
          "frontier contract ignores the 300-token threshold");

    // Low capability with a small target keeps the micro-fill mode.
    CHECK(AdaEditSelector::select_format(unit_of_tokens(100), low_contract()).format ==
              AdaEditFormat::AST_HOLE_MICRO_FILL,
          "low-capability contract keeps micro-fill below the hole cap");
    return true;
}

bool test_ada_selector_planned_holes_contract_vs_static() {
    const std::string target = unit_of_tokens(450);

    DispatchContract wide = low_contract();
    wide.max_hole_tokens = 900;

    const auto legacy = AdaEditSelector::select_format(target);
    const auto low    = AdaEditSelector::select_format(target, low_contract());
    const auto high   = AdaEditSelector::select_format(target, wide);

    CHECK(legacy.hole_cap_tokens == AdaEditSelector::kThresholdTokens,
          "no contract resolves the legacy 300-token hole cap");
    CHECK(low.hole_cap_tokens == 180 && high.hole_cap_tokens == 900,
          "the contract's hole cap is carried on the selection");

    CHECK(legacy.planned_holes == 2, "450 tokens at the static 300 -> 2 holes");
    CHECK(low.planned_holes >= 3, "450 tokens at a 180-token hole -> at least 3 holes");
    CHECK(high.planned_holes == 1, "450 tokens at a 900-token hole -> 1 hole");
    CHECK(legacy.planned_holes != low.planned_holes,
          "negative control: the static threshold splits differently, so the contract path is used");
    return true;
}

// ---------------------------------------------------------------------------
// (b2) decompose_and_assemble is planned against the contract hole cap
// ---------------------------------------------------------------------------

std::string decomposition_baseline(size_t statements) {
    std::string s =
        "#include <cstdint>\n"
        "int64_t body_fn(int64_t x) {\n"
        "    int64_t acc = x;\n";
    for (size_t i = 0; i < statements; ++i) s += "    acc += 1;\n";
    s += "    return acc;\n}\n";
    return s;
}

bool test_decomposition_split_uses_contract_hole_cap() {
    namespace fs = std::filesystem;
    const fs::path scratch = fs::temp_directory_path() / "cyber_pB102_decomp";
    std::error_code ec;
    fs::remove_all(scratch, ec);
    fs::create_directories(scratch, ec);

    cyber::pipeline::DecompositionRequest req;
    req.baseline_code = decomposition_baseline(112); // ~450-token body
    req.target_symbol = "body_fn";
    req.budget_tokens = 4000; // the nominal window fits the whole body
    req.compile_cmd_template = "g++ -std=c++23 -fsyntax-only {SRC}";
    req.scratch_dir = scratch.string();

    cyber::pipeline::HoleCodeProvider identity =
        [](const std::string& hole, size_t, size_t, const std::string&,
           uint64_t, uint64_t) {
            cyber::pipeline::HoleReplacement rep;
            rep.code = hole;
            return rep;
        };

    DispatchContract low = low_contract();          // hole cap 180
    DispatchContract wide = low_contract();          // hole cap 900
    wide.max_hole_tokens = 900;

    const auto whole = cyber::pipeline::decompose_and_assemble(req, identity);
    CHECK(whole.ok && whole.holes == 1,
          "a wide nominal window keeps one hole without a contract: " + whole.reason);

    const auto low_dec = cyber::pipeline::decompose_and_assemble(req, low, identity);
    const auto wide_dec = cyber::pipeline::decompose_and_assemble(req, wide, identity);

    // Negative control: the static 300-token threshold, no contract.
    cyber::pipeline::DecompositionRequest static_req = req;
    static_req.budget_tokens = AdaEditSelector::kThresholdTokens;
    const auto static_dec = cyber::pipeline::decompose_and_assemble(static_req, identity);

    CHECK(low_dec.ok, "low-capability contract decomposition succeeds: " + low_dec.reason);
    CHECK(low_dec.holes >= 3,
          "a 450-token body with a 180-token hole cap splits into >= 3 holes, got " +
              std::to_string(low_dec.holes));
    CHECK(wide_dec.ok && wide_dec.holes == 1,
          "the same body with a 900-token hole cap keeps 1 hole, got " +
              std::to_string(wide_dec.holes));
    CHECK(static_dec.ok && static_dec.holes != low_dec.holes,
          "negative control: the static 300 threshold splits differently (" +
              std::to_string(static_dec.holes) + " vs " +
              std::to_string(low_dec.holes) + "), proving the contract path is used");
    return true;
}

// ---------------------------------------------------------------------------
// (c) Tessera-Code 4-tier fuzzy seeker
// ---------------------------------------------------------------------------

bool test_fuzzy_seeker_tiers_and_no_false_match() {
    using cyber::iso::seek_lines_4tier;

    const std::string lq = "\xE2\x80\x9C"; // U+201C
    const std::string rq = "\xE2\x80\x9D"; // U+201D
    const std::vector<std::string> haystack = {
        "int a = 0;",                                 // 0 exact
        "int x = 1;   ",                              // 1 trailing whitespace
        "    int y = 2;",                             // 2 leading whitespace
        "const char* s = " + lq + "hello" + rq + ";", // 3 smart quotes
    };

    CHECK(seek_lines_4tier(haystack, {"int a = 0;"}) == 0, "tier 1 exact");
    CHECK(seek_lines_4tier(haystack, {"int x = 1;"}) == 1, "tier 2 trailing whitespace");
    CHECK(seek_lines_4tier(haystack, {"int y = 2;"}) == 2, "tier 3 leading whitespace");
    CHECK(seek_lines_4tier(haystack, {"const char* s = \"hello\";"}) == 3,
          "tier 4 unicode smart quotes normalized");

    // A genuinely absent pattern never matches, at any tier.
    CHECK(!seek_lines_4tier(haystack, {"int missing = 9;"}).has_value(),
          "absent pattern is typed nullopt");
    // Interior whitespace is not a tier: this must not match line 2.
    CHECK(!seek_lines_4tier(haystack, {"int  y = 2;"}).has_value(),
          "interior whitespace difference is not silently normalized");
    // Different quotes are only equal after tier 4, and only if punctuation
    // normalization maps them; a different word must still fail at tier 4.
    CHECK(!seek_lines_4tier(haystack, {"const char* s = \"goodbye\";"}).has_value(),
          "tier 4 does not invent a match");
    return true;
}

// ---------------------------------------------------------------------------
// (d) ContextBudget::assemble BrainFog partition
// ---------------------------------------------------------------------------

std::vector<ContextMessage> history_of(size_t count, uint64_t tokens_each) {
    std::vector<ContextMessage> msgs;
    for (size_t i = 0; i < count; ++i) {
        ContextMessage m;
        m.id = "h" + std::to_string(i);
        m.role = (i % 2 == 0) ? ContextRole::USER : ContextRole::ASSISTANT;
        m.content = "history " + std::to_string(i) + " " + std::string(32, 'h');
        m.tokens = tokens_each; // deterministic measured cost
        msgs.push_back(std::move(m));
    }
    return msgs;
}

bool test_context_partition_8k_vs_262k() {
    const std::vector<ContextMessage> one = history_of(1, 10);

    ContextBudget small(1u << 20, 8192);
    auto a_small = small.assemble(one);
    CHECK(a_small.ok(), "8k-window assembly ok");

    ContextBudget wide(1u << 20, 262144);
    auto a_wide = wide.assemble(one);
    CHECK(a_wide.ok(), "262k-window assembly ok");

    const auto& s = a_small.accounting;
    const auto& w = a_wide.accounting;

    // The partition is a function of the window, not a fixed size.
    CHECK(s.output_reserve_tokens == 1024 && w.output_reserve_tokens == 32768,
          "output reserve scales with the window");
    CHECK(s.usable_tokens == 7168 && w.usable_tokens == 229376,
          "usable tokens scale with the window");
    CHECK(s.hot_tokens == 1075 && w.hot_tokens == 24000,
          "hot region is the BrainFog share, capped at 24000");
    CHECK(s.warm_tokens == 358 && w.warm_tokens == 11468,
          "warm region is the BrainFog share");
    CHECK(s.effective_budget == 7168 && w.effective_budget == 229376,
          "effective budget is the window's usable tokens here");
    CHECK(s.hot_tokens != w.hot_tokens && s.warm_tokens != w.warm_tokens,
          "8k and 262k do not share fixed sizes");
    CHECK(s.window_tokens == 8192 && w.window_tokens == 262144,
          "window is reported");
    return true;
}

bool test_context_partition_drives_assembly() {
    const auto msgs = history_of(40, 100); // 4000 measured tokens

    // Same 100k caller budget, different windows: the 8k partition (hot+warm
    // ~1433) must compact, the 262k partition (hot+warm ~35468) must not.
    ContextBudget small(100000, 8192);
    auto a_small = small.assemble(msgs);
    CHECK(a_small.ok(), "8k-window assembly ok");
    CHECK(a_small.accounting.summarized > 0 && a_small.accounting.compacted,
          "8k partition actually compacts 4000 tokens");
    CHECK(a_small.accounting.tokens_after_estimate <=
              a_small.accounting.hot_tokens + a_small.accounting.warm_tokens,
          "kept working set stays inside the hot+warm partition");

    ContextBudget wide(100000, 262144);
    auto a_wide = wide.assemble(msgs);
    CHECK(a_wide.ok(), "262k-window assembly ok");
    CHECK(a_wide.accounting.summarized == 0 && !a_wide.accounting.compacted,
          "262k partition keeps the same 4000 tokens verbatim");

    // And the legacy fixed budget does not compact either: the difference is
    // the partition, not the caller's 100k number.
    ContextBudget legacy(100000);
    auto a_legacy = legacy.assemble(msgs);
    CHECK(a_legacy.ok() && a_legacy.accounting.summarized == 0,
          "fixed-budget legacy mode does not compact 4000 tokens");
    CHECK(a_small.accounting.hot_messages < a_legacy.accounting.hot_messages,
          "8k partition keeps fewer verbatim messages than the fixed budget");
    return true;
}

bool test_context_pinned_survives_and_is_cited_in_cold() {
    // Normal case: pinned facts are kept in cold and cited.
    {
        std::vector<ContextMessage> msgs = history_of(4, 50);
        ContextMessage pin;
        pin.id = "pin-system";
        pin.role = ContextRole::SYSTEM;
        pin.pinned = true;
        pin.pinned_reason = "system prompt";
        pin.content = "SYSTEM: never export quarantined material";
        pin.tokens = 40;
        msgs.insert(msgs.begin(), pin);

        ContextBudget b(1u << 20, 8192);
        auto a = b.assemble(msgs);
        CHECK(a.ok(), "pinned assembly ok");
        CHECK(a.accounting.cold_messages == 1, "one cold fact");
        CHECK(a.accounting.cold_citations.size() == 1 &&
                  a.accounting.cold_citations[0] == "pin-system",
              "cold fact cited by id");
        bool present = false;
        for (const auto& m : a.messages) present = present || (m.id == "pin-system" && m.pinned);
        CHECK(present, "pinned fact survives verbatim");
    }

    // Over budget: pinned alone exceeds the effective budget. BrainFog mode
    // keeps them and reports them in cold with citations (typed refusal).
    {
        std::vector<ContextMessage> msgs = history_of(4, 50);
        ContextMessage pin;
        pin.id = "pin-approval";
        pin.role = ContextRole::TOOL;
        pin.pinned = true;
        pin.pinned_reason = "open approval";
        pin.content = "APPROVAL pending";
        pin.tokens = 150;
        msgs.push_back(pin);

        ContextBudget b(100, 8192); // effective = min(100, 7168) = 100
        auto a = b.assemble(msgs);
        CHECK(!a.ok(), "pinned overflow is a typed refusal");
        CHECK(a.accounting.nodata_reason == "NODATA:pinned-exceeds-budget:kept-in-cold",
              "pinned overflow reason names the cold report");
        CHECK(a.accounting.cold_overflow, "cold overflow flagged");
        CHECK(a.messages.size() == 1 && a.messages[0].id == "pin-approval",
              "pinned fact survives even over budget");
        CHECK(a.accounting.cold_citations.size() == 1 &&
                  a.accounting.cold_citations[0] == "pin-approval",
              "over-budget pinned fact is cited");

        // Legacy fixed-budget mode keeps the hard refusal: no messages.
        ContextBudget legacy(100);
        auto l = legacy.assemble(msgs);
        CHECK(!l.ok() && l.accounting.nodata_reason == "NODATA:budget-too-small-for-pinned" &&
                  l.messages.empty(),
              "legacy fixed-budget pinned overflow still refuses with no messages");
    }
    return true;
}

// ---------------------------------------------------------------------------
// (f) ContextBudget: set_model_window() re-derives, never a stale value
// ---------------------------------------------------------------------------

bool test_context_budget_set_model_window_rederives() {
    // Default construction: no budget, no window -> typed NODATA, never a
    // silent fixed default.
    ContextBudget b;
    CHECK(b.budget() == 0, "no window and no budget: budget() is 0 (typed NODATA)");
    {
        auto refused = b.assemble(history_of(1, 10));
        CHECK(!refused.ok() && refused.accounting.nodata_reason == "NODATA:zero-budget",
              "no window and no budget refuses with NODATA:zero-budget");
        CHECK(refused.accounting.effective_budget == 0, "no window: nothing was derived");
    }

    // A window becomes known after construction: assemble must derive from it
    // instead of keeping the stale 0.
    b.set_model_window(4'000'000);
    const auto wide_part = b.partition();
    CHECK(wide_part.usable_tokens > 32'768,
          "4M window is not clipped to a legacy 32k default");
    CHECK(b.budget() == wide_part.usable_tokens, "budget() derives from the 4M window");
    auto wide = b.assemble(history_of(1, 10));
    CHECK(wide.ok(), "4M-window assembly after default construction is ok");
    CHECK(wide.accounting.effective_budget == wide_part.usable_tokens,
          "assemble uses the derived 4M budget, not the stale 0");
    CHECK(wide.accounting.effective_budget > 0, "never 0 when a window is known");
    CHECK(wide.accounting.window_tokens == 4'000'000, "the partition saw the 4M window");

    // A budget derived from a small window must not survive a window upgrade.
    ContextBudget upgraded(0, 8192);
    auto small = upgraded.assemble(history_of(1, 10));
    CHECK(small.ok() && small.accounting.effective_budget == 7168,
          "8k window derives its BrainFog usable budget");
    upgraded.set_model_window(4'000'000);
    auto grown = upgraded.assemble(history_of(1, 10));
    CHECK(grown.ok(), "upgraded window assembles");
    CHECK(grown.accounting.effective_budget == wide_part.usable_tokens,
          "set_model_window replaced the 8k-derived budget (no stale small value)");
    CHECK(grown.accounting.effective_budget > small.accounting.effective_budget,
          "4M effective budget exceeds the 8k one");

    // The reverse direction: a huge derived budget must not survive a downgrade.
    upgraded.set_model_window(8192);
    auto shrunk = upgraded.assemble(history_of(1, 10));
    CHECK(shrunk.ok() && shrunk.accounting.effective_budget == 7168,
          "set_model_window(8k) tightens again");

    // An explicit budget is a caller pin, not a stale derivation: it stays a
    // hard upper bound that the partition can only tighten.
    ContextBudget pinned(100'000);
    pinned.set_model_window(4'000'000);
    auto pinned_wide = pinned.assemble(history_of(1, 10));
    CHECK(pinned_wide.ok() && pinned_wide.accounting.effective_budget == 100'000,
          "explicit budget is kept as the hard upper bound");
    pinned.set_model_window(8192);
    auto pinned_small = pinned.assemble(history_of(1, 10));
    CHECK(pinned_small.ok() && pinned_small.accounting.effective_budget == 7168,
          "the partition tightens an explicit budget");
    // set_budget(0) returns to the derived regime.
    pinned.set_budget(0);
    auto unpinned = pinned.assemble(history_of(1, 10));
    CHECK(unpinned.ok() && unpinned.accounting.effective_budget == 7168,
          "set_budget(0) derives from the current window again");
    return true;
}

bool test_context_budget_8k_window_fits() {
    ContextBudget b;
    b.set_model_window(8192);
    auto a = b.assemble(history_of(4, 50)); // 200 measured tokens
    CHECK(a.ok(), "8k-window assembly of a small request is ok");
    CHECK(a.accounting.effective_budget == 7168, "8k effective budget is the usable partition");
    CHECK(a.messages.size() == 4 && a.accounting.summarized == 0 && !a.accounting.compacted,
          "a small request fits the 8k window verbatim");
    CHECK(a.accounting.tokens_after_estimate <= a.accounting.effective_budget,
          "kept tokens stay inside the effective budget");
    return true;
}

// ---------------------------------------------------------------------------
// (g) Legacy no-contract AdaEdit fallback and the window-aware decoder
// ---------------------------------------------------------------------------

bool test_ada_legacy_fallback_boundary() {
    CHECK(AdaEditSelector::kThresholdTokens == 300,
          "the legacy no-contract threshold is the documented 300");

    // 299 -> whole unit; 300 -> block diff. The boundary is exactly the
    // documented one, not a weakened approximation.
    CHECK(AdaEditSelector::select_format(unit_of_tokens(299)).format ==
              AdaEditFormat::WHOLE_UNIT_REWRITE,
          "299 tokens keeps the legacy WHOLE_UNIT_REWRITE fallback");
    CHECK(AdaEditSelector::select_format(unit_of_tokens(300)).format ==
              AdaEditFormat::AST_BLOCK_DIFF,
          "300 tokens keeps the legacy AST_BLOCK_DIFF fallback");

    // The same 300-token target under a contract is decided by the calibrated
    // hole cap, not by the legacy constant.
    CHECK(AdaEditSelector::select_format(unit_of_tokens(300), low_contract()).format ==
              AdaEditFormat::AST_HOLE_MICRO_FILL,
          "a contract with a 180-token hole decomposes a 300-token target");
    CHECK(AdaEditSelector::select_format(unit_of_tokens(300), frontier_contract()).format ==
              AdaEditFormat::ANCHORED_BLOCK_PATCH,
          "a frontier contract widens the same 300-token target");
    return true;
}

bool test_decoder_window_reasoning_ratio() {
    using cyber::fleet::derive_max_think_tokens;

    const size_t think_8k = derive_max_think_tokens(8192, 0.5);
    const size_t think_4m = derive_max_think_tokens(4'000'000, 0.5);
    CHECK(think_8k > 512, "the 8k window is not held to the old 512-token cap");
    CHECK(think_4m > think_8k, "the think budget grows with the window");
    CHECK(derive_max_think_tokens(0, 0.5) > 512,
          "no window keeps the conservative fallback, not 512");
    CHECK(derive_max_think_tokens(8192, 0.0) == think_8k,
          "an uncalibrated ratio uses the documented prior");

    // The window-aware constructor resolves the same budget: 2048 * 0.5.
    TwoStageDecoderFSM fsm(0, 2048, 0.5, ReasoningChannel::InlineThinkTags);
    for (size_t i = 0; i < 1024; ++i) (void)fsm.ingest_token("x ");
    CHECK(fsm.stage() != DecoderStage::ERROR_ABORT,
          "1024 tokens fit the derived 1024-token think budget");
    (void)fsm.ingest_token("x ");
    CHECK(fsm.stage() == DecoderStage::ERROR_ABORT,
          "the derived budget is still a real bound at 1025");
    return true;
}

struct TestCase {
    const char* name;
    bool (*fn)();
};

} // namespace

int main() {
    const TestCase cases[] = {
        {"decoder_none_starts_in_answer_stage", test_decoder_none_starts_in_answer_stage},
        {"decoder_inline_tags_split", test_decoder_inline_tags_split},
        {"decoder_unterminated_think_is_typed_nodata",
         test_decoder_unterminated_think_is_typed_nodata},
        {"decoder_separate_field", test_decoder_separate_field},
        {"decoder_legacy_fixture_still_aborts", test_decoder_legacy_fixture_still_aborts},
        {"ada_selector_contract_overrides_static_threshold",
         test_ada_selector_contract_overrides_static_threshold},
        {"ada_selector_planned_holes_contract_vs_static",
         test_ada_selector_planned_holes_contract_vs_static},
        {"decomposition_split_uses_contract_hole_cap",
         test_decomposition_split_uses_contract_hole_cap},
        {"fuzzy_seeker_tiers_and_no_false_match", test_fuzzy_seeker_tiers_and_no_false_match},
        {"context_partition_8k_vs_262k", test_context_partition_8k_vs_262k},
        {"context_partition_drives_assembly", test_context_partition_drives_assembly},
        {"context_pinned_survives_and_is_cited_in_cold",
         test_context_pinned_survives_and_is_cited_in_cold},
        {"context_budget_set_model_window_rederives",
         test_context_budget_set_model_window_rederives},
        {"context_budget_8k_window_fits", test_context_budget_8k_window_fits},
        {"ada_legacy_fallback_boundary", test_ada_legacy_fallback_boundary},
        {"decoder_window_reasoning_ratio", test_decoder_window_reasoning_ratio},
        {"sleep_zone_env_and_typed_reason", test_sleep_zone_env_and_typed_reason},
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
