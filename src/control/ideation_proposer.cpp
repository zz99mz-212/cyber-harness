#include "cyber/ideation_proposer.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <sstream>
#include <string_view>
#include <utility>

#include "cyber/context_manager.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/provider_pool.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/provider_transport.hpp"
#include "cyber/subq_client.hpp"
#include "cyber/tokenizer.hpp"

namespace cyber::invent {

namespace {

/* The process-wide provider stack, installed by the hosting daemon
 * (cyberd.cpp, Plan 30 lane L1.3). Null in a plain library embedder, where the
 * proposer falls back to the provider transport with the documented SubQ row.
 * Non-owning: the pool and registry outlive the proposer. */
fleet::ProviderPool*     g_process_pool     = nullptr;
fleet::ProviderRegistry* g_process_registry = nullptr;

// Append a typed reason, keeping every earlier one. Reasons are ';'-separated
// so a caller can match each with find() (same convention as invent()).
void append_reason(std::string* nodata, const std::string& reason) {
    if (nodata == nullptr || reason.empty()) return;
    if (!nodata->empty()) *nodata += ";";
    *nodata += reason;
}

std::string trim(std::string_view text) {
    const std::size_t first = text.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) return {};
    const std::size_t last = text.find_last_not_of(" \t\r\n");
    return std::string(text.substr(first, last - first + 1));
}

// One prompt line per field: newlines and tabs become spaces and runs of
// spaces collapse, so a seed never breaks the prompt structure.
std::string one_line(std::string_view text) {
    std::string out;
    bool pending_space = false;
    for (const char ch : text) {
        const bool space = ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
        if (space) {
            pending_space = !out.empty();
            continue;
        }
        if (pending_space) out.push_back(' ');
        pending_space = false;
        out.push_back(ch);
    }
    return out;
}

void append_field(std::ostringstream& os, const char* key, const std::string& value) {
    if (value.empty()) return;
    os << " " << key << "=" << one_line(value);
}

// The seven string fields of one proposal, in contract order.
constexpr std::string_view kProposalFields[] = {
    "title", "thesis", "acceptance_test", "target_file", "target_symbol", "scale", "rationale"};

bool read_all_fields(const json::Value& row, ProposedIdea* idea) {
    return json::read_string(row, "title", &idea->title) &&
           json::read_string(row, "thesis", &idea->thesis) &&
           json::read_string(row, "acceptance_test", &idea->acceptance_test) &&
           json::read_string(row, "target_file", &idea->target_file) &&
           json::read_string(row, "target_symbol", &idea->target_symbol) &&
           json::read_string(row, "scale", &idea->scale) &&
           json::read_string(row, "rationale", &idea->rationale);
}

/* ============================================================================
 * Prompt budgeting
 *
 * The proposer prompt is model input, so it is compiled against the model's
 * own context window instead of being dumped unbounded. The plan names the
 * compiler DynamicContextCompiler; the shipped pieces today are the BrainFog
 * scalar projection (context_manager.hpp) and Tokenizer (tokenizer.hpp), and
 * this function composes exactly those:
 *
 *   window = CYBER_CONTEXT_WINDOW_TOKENS when set (an embedder that knows its
 *            model: 8,192 for a local LM Studio row), else the documented SubQ
 *            Savant row (4,000,000, subq_client.hpp);
 *   budget = brainfog_usable_tokens(window)
 *          = window - clamp(window / 8, 1024, 65536);
 *   tokens = Tokenizer::count - a MODEL:byte-fallback estimate, never a
 *            billing receipt.
 *
 * Priority is objective -> brief -> seed lines -> output contract. A seed that
 * does not fit is reported in one explicit overflow line (never silently
 * dropped), and the whole prompt is finally truncated under the budget as a
 * last resort for a window too small for even the contract.
 * ========================================================================== */

std::uint32_t proposer_window_tokens() {
    constexpr std::uint64_t kDefault = fleet::kSubqSavant14WindowTokens;
    const char* raw = std::getenv("CYBER_CONTEXT_WINDOW_TOKENS");
    if (raw == nullptr || *raw == '\0') return static_cast<std::uint32_t>(kDefault);
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(raw, &end, 10);
    if (end == raw || end == nullptr || *end != '\0' || parsed == 0) {
        return static_cast<std::uint32_t>(kDefault);
    }
    return static_cast<std::uint32_t>(
        std::min<unsigned long long>(parsed, std::numeric_limits<std::uint32_t>::max()));
}

} // namespace

/* Binds the process-wide pool so make_subq_proposer dispatches through it
 * (ranked choices, per-model retry, AIMD) instead of a single hardcoded
 * client. Declared locally in cyberd.cpp because ideation_proposer.hpp is not
 * owned by lane L1.3; the integration parent may move it into the header. */
void bind_process_provider_pool(fleet::ProviderPool*     pool,
                                fleet::ProviderRegistry* registry) {
    g_process_pool     = pool;
    g_process_registry = registry;
}

std::string build_proposer_prompt(const std::vector<Seed>& seeds, const std::string& brief,
                                  std::size_t max_ideas, std::uint32_t window_tokens) {
    std::vector<Seed> ordered = seeds;
    std::sort(ordered.begin(), ordered.end(), [](const Seed& a, const Seed& b) {
        if (a.id != b.id) return a.id < b.id;
        return a.text < b.text;
    });

    const control::Tokenizer tokenizer;
    const auto token_count = [&tokenizer](const std::string& text) -> std::size_t {
        return tokenizer.count(text).tokens;
    };
    /* An explicit window from the caller is the live provider context budget;
     * without one fall back to the SubQ-sized environment/default (embedders). */
    const std::uint32_t window =
        window_tokens != 0 ? window_tokens : proposer_window_tokens();
    const std::uint64_t budget = ctxm::brainfog_usable_tokens(window);

    // The contract is the part a model must never lose: build it first and
    // charge it before any seed line.
    std::ostringstream tail;
    tail << "\nOutput contract (strict):\n";
    tail << "Return a JSON array only. Every element is exactly this object shape:\n";
    tail << "{";
    for (std::size_t i = 0; i < sizeof(kProposalFields) / sizeof(kProposalFields[0]); ++i) {
        if (i != 0) tail << ",";
        tail << "\"" << kProposalFields[i] << "\":";
        if (kProposalFields[i] == "acceptance_test") {
            tail << "\"metric=...; control=...; threshold=...\"";
        } else {
            tail << "\"...\"";
        }
    }
    tail << "}\n";
    tail << "Rules:\n";
    tail << "- acceptance_test MUST be \"metric=...; control=...; threshold=...\" with all three "
            "parts non-empty and the control different from the metric.\n";
    tail << "- target_file and target_symbol, when given, MUST name a path or symbol inside this "
            "harness.\n";
    tail << "- scale MUST be one of: ";
    for (std::size_t i = 0; i < sizeof(kAllScales) / sizeof(kAllScales[0]); ++i) {
        if (i != 0) tail << ", ";
        tail << scale_name(kAllScales[i]);
    }
    tail << ".\n";
    if (max_ideas != 0) tail << "- Return at most " << max_ideas << " ideas.\n";
    tail << "- No prose outside the array.\n";
    tail << "- Do not wrap the JSON array in a markdown code fence.\n";

    std::ostringstream head;
    head << "Objective: architect THIS cyber harness - the C++23/AVX2 microkernel, daemon, CLI, "
            "MCP server and Avalonia cockpit.\n";
    head << "Lifetime sessions and workspace plans are EVIDENCE about mechanisms, tooling, "
            "workflows and technology the harness needs - never text to copy.\n";
    if (!brief.empty()) {
        // The brief is one more unbounded input: budget it to a tenth of the
        // window and mark any cut with the tokenizer's explicit marker.
        const std::size_t brief_share = static_cast<std::size_t>(budget / 10);
        head << "\nBrief: " << tokenizer.truncate_to_tokens(one_line(brief), brief_share) << "\n";
    }
    head << "\nSeed count: " << ordered.size() << "\n";

    const std::size_t head_tokens = token_count(head.str());
    const std::size_t tail_tokens = token_count(tail.str());
    // One explicit overflow line is always reserved when there are seeds, so
    // the reason for a short list is never lost to the budget itself.
    constexpr std::size_t kOverflowReserveTokens = 48;
    std::size_t used = head_tokens + tail_tokens + (ordered.empty() ? 0 : kOverflowReserveTokens);

    std::vector<std::string> seed_texts;
    std::vector<std::size_t> seed_costs;
    for (const Seed& seed : ordered) {
        std::ostringstream line;
        line << "-";
        append_field(line, "id", seed.id);
        append_field(line, "kind", seed.kind);
        append_field(line, "scale", scale_name(seed.scale));
        append_field(line, "text", seed.text);
        append_field(line, "target_file", seed.target_file);
        append_field(line, "target_symbol", seed.target_symbol);
        append_field(line, "evidence", seed.evidence);
        line << "\n";
        const std::string text = line.str();
        const std::size_t cost = token_count(text);
        if (budget != 0 && used + cost > budget) break;  // deterministic prefix
        used += cost;
        seed_texts.push_back(text);
        seed_costs.push_back(cost);
    }

    // The receipt is not optional: if the real overflow line (it carries the
    // counts and the budget) would not fit in the reserved space, drop listed
    // seeds until it does. Every dropped seed is then named by the receipt, so
    // no seed is ever silently omitted.
    const auto overflow_line = [&](std::size_t listed) -> std::string {
        const std::size_t omitted = ordered.size() - listed;
        if (omitted == 0) return {};
        std::ostringstream line;
        line << "Seed overflow: " << omitted << " of " << ordered.size()
             << " seeds omitted; the prompt is budgeted to " << budget
             << " tokens (window " << window << ").\n";
        return line.str();
    };
    std::size_t listed = seed_texts.size();
    std::size_t content = head_tokens + tail_tokens;
    for (const std::size_t cost : seed_costs) content += cost;
    while (listed > 0 && budget != 0 &&
           content + token_count(overflow_line(listed)) > budget) {
        content -= seed_costs[listed - 1];
        --listed;
    }

    std::ostringstream os;
    os << head.str();
    for (std::size_t i = 0; i < listed; ++i) os << seed_texts[i];
    os << overflow_line(listed);
    os << tail.str();

    std::string prompt = os.str();
    if (budget != 0 && token_count(prompt) > budget) {
        // Last resort (a window too small for the contract): keep the budget
        // after the marker, which is not charged to it.
        const std::size_t marker =
            token_count(std::string(control::Tokenizer::kTruncationMarker));
        const std::size_t keep =
            budget > marker ? static_cast<std::size_t>(budget) - marker : 0;
        prompt = tokenizer.truncate_to_tokens(prompt, keep, false);
    }
    return prompt;
}

std::vector<ProposedIdea> parse_proposals(const std::string& json_text, std::string* nodata) {
    std::vector<ProposedIdea> out;

    const json::ParseResult parsed = json::parse(json_text);
    if (!parsed.ok) {
        append_reason(nodata,
                      std::string("NODATA:proposer:parse:") + json::parse_error_name(parsed.error));
        return out;
    }
    if (parsed.value.kind != json::Value::Kind::Array) {
        append_reason(nodata, "NODATA:proposer:not-array");
        return out;
    }

    for (std::size_t i = 0; i < parsed.value.items.size(); ++i) {
        const json::Value& row = parsed.value.items[i];
        const std::string row_no = std::to_string(i + 1);
        if (row.kind != json::Value::Kind::Object) {
            append_reason(nodata, "NODATA:proposer:invalid-row:" + row_no);
            continue;
        }
        ProposedIdea idea;
        if (!read_all_fields(row, &idea)) {
            append_reason(nodata, "NODATA:proposer:invalid-row:" + row_no);
            continue;
        }
        if (trim(idea.title).empty() && trim(idea.thesis).empty()) {
            append_reason(nodata, "NODATA:proposal:empty");
            continue;
        }
        out.push_back(std::move(idea));
    }
    return out;
}

IdeationProposer make_proposer(ProposerTransport transport, std::string brief) {
    return [transport = std::move(transport), brief = std::move(brief)](
               const std::vector<Seed>& seeds, std::size_t max_ideas,
               std::string* nodata) -> std::vector<ProposedIdea> {
        if (!transport) {
            append_reason(nodata, "NODATA:proposer:no-transport");
            return {};
        }
        const std::string prompt = build_proposer_prompt(seeds, brief, max_ideas);
        std::string transport_nodata;
        const std::string reply = transport(prompt, &transport_nodata);
        append_reason(nodata, transport_nodata);
        return parse_proposals(reply, nodata);
    };
}

IdeationProposer make_subq_proposer(std::string model, std::string brief) {
    (void)model;
    /* Production path: the daemon's process-wide pool ranks every live
     * provider/model and retries a rejected answer on a sibling. */
    if (g_process_pool != nullptr && g_process_registry != nullptr) {
        return fleet::make_pool_proposer(*g_process_pool, *g_process_registry,
                                         fleet::call_provider, std::move(brief));
    }
    /* SubQ retired 2026-12-21 (no longer free): fail closed with typed NODATA
     * when no pool provider is bound instead of dialing api.subq.ai. */
    return make_proposer(
        [](const std::string&, std::string* nodata) -> std::string {
            append_reason(nodata, "NODATA:no-provider-configured");
            return {};
        },
        std::move(brief));
}

} // namespace cyber::invent
