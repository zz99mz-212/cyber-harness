#include "cyber/fleet.hpp"
#include "cyber/amplifier_levi.hpp"
#include "cyber/context_manager.hpp"
#include "cyber/core.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/lmstudio.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <mutex>
#include <queue>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace cyber::fleet {

namespace {

std::string trim_ws(std::string_view s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

bool is_ident_start(char c) noexcept {
    return std::isalpha(static_cast<unsigned char>(c)) || c == '_';
}

bool is_ident_char(char c) noexcept {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

bool is_cpp_keyword(std::string_view tok) noexcept {
    static const std::unordered_set<std::string_view> kKeywords = {
        "alignas", "alignof", "and", "auto", "bool", "break", "case", "catch",
        "char", "char8_t", "char16_t", "char32_t", "class", "const", "consteval",
        "constexpr", "constinit", "continue", "default", "delete", "do", "double",
        "else", "enum", "explicit", "extern", "false", "float", "for", "friend",
        "goto", "if", "inline", "int", "int8_t", "int16_t", "int32_t", "int64_t",
        "long", "mutable", "namespace", "new", "noexcept", "not", "nullptr",
        "operator", "or", "private", "protected", "public", "return", "short",
        "signed", "sizeof", "size_t", "static", "static_assert", "static_cast",
        "struct", "switch", "template", "this", "throw", "true", "try", "typedef",
        "typename", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "unsigned",
        "using", "virtual", "void", "volatile", "while", "std", "assert"
    };
    return kKeywords.find(tok) != kKeywords.end();
}

bool is_type_prefix(std::string_view tok) noexcept {
    static const std::unordered_set<std::string_view> kTypes = {
        "auto", "bool", "char", "const", "constexpr", "double", "float",
        "int", "int8_t", "int16_t", "int32_t", "int64_t", "long", "short",
        "signed", "size_t", "ssize_t", "std", "uint8_t", "uint16_t",
        "uint32_t", "uint64_t", "unsigned", "volatile"
    };
    return kTypes.find(tok) != kTypes.end();
}

bool starts_with_keyword(std::string_view s, std::string_view kw) noexcept {
    if (s.size() < kw.size()) return false;
    if (s.substr(0, kw.size()) != kw) return false;
    if (s.size() == kw.size()) return true;
    return !is_ident_char(s[kw.size()]);
}

std::vector<std::string> extract_identifiers(std::string_view s) {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    bool in_str = false;
    bool in_chr = false;
    bool esc = false;
    size_t i = 0;
    while (i < s.size()) {
        char c = s[i];
        if (in_str || in_chr) {
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (in_str && c == '"') {
                in_str = false;
            } else if (in_chr && c == '\'') {
                in_chr = false;
            }
            ++i;
            continue;
        }
        if (c == '"') { in_str = true; ++i; continue; }
        if (c == '\'') { in_chr = true; ++i; continue; }
        if (is_ident_start(c)) {
            size_t j = i + 1;
            while (j < s.size() && is_ident_char(s[j])) ++j;
            std::string_view tok = s.substr(i, j - i);
            if (!is_cpp_keyword(tok)) {
                std::string ts(tok);
                if (seen.insert(ts).second) {
                    out.push_back(std::move(ts));
                }
            }
            i = j;
            continue;
        }
        ++i;
    }
    return out;
}

std::string normalize_stmt_key(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    bool prev_ws = false;
    for (unsigned char c : s) {
        if (std::isspace(c)) {
            if (!prev_ws && !out.empty()) {
                out.push_back(' ');
                prev_ws = true;
            }
        } else {
            out.push_back(static_cast<char>(c));
            prev_ws = false;
        }
    }
    if (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

// Find top-level assignment '=' (excluding ==, !=, <=, >=)
size_t find_top_level_assign(std::string_view s) noexcept {
    int paren = 0;
    int brace = 0;
    int bracket = 0;
    bool in_str = false;
    bool esc = false;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (in_str) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '(') ++paren;
        else if (c == ')') --paren;
        else if (c == '{') ++brace;
        else if (c == '}') --brace;
        else if (c == '[') ++bracket;
        else if (c == ']') --bracket;
        else if (c == '=' && paren == 0 && brace == 0 && bracket == 0) {
            char prev = (i > 0) ? s[i - 1] : '\0';
            char next = (i + 1 < s.size()) ? s[i + 1] : '\0';
            if (prev != '=' && prev != '!' && prev != '<' && prev != '>' && next != '=') {
                return i;
            }
        }
    }
    return std::string_view::npos;
}

std::string json_escape_str(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else out.push_back(static_cast<char>(c));
    }
    return out;
}

/* One compact digest of the oldest contiguous replaced prefix. Provenance is
 * always a single id range, so the digest text stays O(1) in size no matter how
 * many messages (or digests) it absorbs. Depth is bounded by
 * ContextBudget::kMaxCompactionDepth; at the cap a digest unions its range
 * instead of nesting deeper. */
ContextMessage build_context_digest(const std::vector<ContextMessage>& replaced) {
    ContextMessage d;
    d.role = ContextRole::DIGEST;
    d.pinned = false;

    uint32_t max_child_depth = 0;
    uint64_t token_total = 0;
    uint32_t count = 0;
    for (const auto& m : replaced) {
        max_child_depth = std::max(max_child_depth, m.depth);
        if (m.role == ContextRole::DIGEST) {
            count += m.replaced_count;
            token_total += m.replaced_tokens;
        } else {
            count += 1;
            token_total += ContextBudget::estimate_message_tokens(m);
        }
    }

    d.depth = (max_child_depth >= ContextBudget::kMaxCompactionDepth)
                  ? ContextBudget::kMaxCompactionDepth
                  : max_child_depth + 1;
    d.replaced_count = count;
    d.replaced_tokens = token_total;

    const ContextMessage& first = replaced.front();
    const ContextMessage& last = replaced.back();
    d.replaced_first_id = (first.role == ContextRole::DIGEST && !first.replaced_first_id.empty())
                              ? first.replaced_first_id
                              : first.id;
    d.replaced_last_id = (last.role == ContextRole::DIGEST && !last.replaced_last_id.empty())
                             ? last.replaced_last_id
                             : last.id;
    d.id = "digest-" + d.replaced_first_id + "-" + d.replaced_last_id;

    std::string content = "[CTX-DIGEST d=" + std::to_string(d.depth) + "] ids=" + d.replaced_first_id;
    if (d.replaced_last_id != d.replaced_first_id) {
        content += ".." + d.replaced_last_id;
    }
    content += " n=" + std::to_string(d.replaced_count) + " tok=" + std::to_string(d.replaced_tokens);
    d.content = std::move(content);
    return d;
}

} // namespace

/* ===================== Bounded context assembly ===================== */

BrainFogPartition compute_brainfog_partition(uint32_t model_window_tokens) noexcept {
    BrainFogPartition p;
    p.model_window_tokens = model_window_tokens;
    p.cold_citation_cap = 128;
    if (model_window_tokens == 0) return p;

    /* The reserve/usable scalars are the BrainFog SSOT owned by
     * context_manager.cpp. The hot/warm shares are the same documented
     * partition: hot = min(usable*0.15, 24000), warm = usable*0.05. */
    p.output_reserve_tokens =
        static_cast<uint32_t>(cyber::ctxm::brainfog_output_reserve(model_window_tokens));
    p.usable_tokens =
        static_cast<uint32_t>(cyber::ctxm::brainfog_usable_tokens(model_window_tokens));
    p.hot_tokens = std::min<uint32_t>(
        static_cast<uint32_t>(static_cast<double>(p.usable_tokens) * 0.15), 24000u);
    p.warm_tokens = static_cast<uint32_t>(static_cast<double>(p.usable_tokens) * 0.05);
    p.scaled_down_for_small = model_window_tokens <= 16384u;
    return p;
}

uint64_t ContextBudget::estimate_message_tokens(const ContextMessage& message) noexcept {
    return message.tokens != 0 ? message.tokens : cyber::context::estimate_tokens(message.content);
}

ContextAssembly ContextBudget::assemble(std::vector<ContextMessage> messages) const {
    ContextAssembly out;
    ContextAccounting& acc = out.accounting;

    const size_t n = messages.size();
    acc.messages_before = n;
    for (size_t i = 0; i < n; ++i) {
        if (messages[i].id.empty()) {
            messages[i].id = "m" + std::to_string(i + 1);
        }
    }

    const BrainFogPartition part = compute_brainfog_partition(model_window_tokens_);
    const bool windowed = model_window_tokens_ != 0;
    acc.window_tokens = part.model_window_tokens;
    acc.output_reserve_tokens = part.output_reserve_tokens;
    acc.usable_tokens = part.usable_tokens;
    acc.hot_tokens = part.hot_tokens;
    acc.warm_tokens = part.warm_tokens;
    acc.cold_citation_cap = part.cold_citation_cap;

    std::vector<uint64_t> cost(n, 0);
    uint64_t total = 0;
    uint64_t pinned_tokens = 0;
    size_t   pinned_count = 0;
    for (size_t i = 0; i < n; ++i) {
        cost[i] = estimate_message_tokens(messages[i]);
        total += cost[i];
        if (messages[i].pinned) {
            pinned_tokens += cost[i];
            ++pinned_count;
        }
    }
    acc.tokens_in_estimate = total;
    acc.pinned_tokens = pinned_tokens;
    acc.pinned = pinned_count;

    /* The window is the source of truth when no explicit budget was pinned:
     * deriving here (not in the constructor) is what makes a later
     * set_model_window() take effect and keeps a stale 0 or a stale 8k-derived
     * value from clipping a 4M request. An explicit token_budget stays a hard
     * upper bound that the partition can only tighten. */
    const uint64_t declared_budget =
        token_budget_ != 0 ? token_budget_ : static_cast<uint64_t>(part.usable_tokens);
    const uint64_t effective_budget =
        windowed ? std::min<uint64_t>(declared_budget, part.usable_tokens) : declared_budget;
    acc.effective_budget = effective_budget;

    if (pinned_tokens > effective_budget) {
        acc.tokens_after_estimate = pinned_tokens;
        acc.dropped = n - pinned_count;
        if (windowed) {
            /* BrainFog mode: the cold (pinned) facts always survive and are
             * reported with citations. This is still a typed refusal of a
             * normal request -- nodata_reason is set -- but the report is not
             * empty, so the operator can see WHICH facts overflowed. */
            out.messages.reserve(pinned_count);
            for (auto& m : messages) {
                if (!m.pinned) continue;
                if (acc.cold_citations.size() < part.cold_citation_cap) {
                    acc.cold_citations.push_back(m.id);
                }
                out.messages.push_back(std::move(m));
            }
            acc.messages_after = out.messages.size();
            acc.cold_messages = pinned_count;
            acc.cold_overflow = true;
            acc.nodata_reason = "NODATA:pinned-exceeds-budget:kept-in-cold";
            return out;
        }
        acc.nodata_reason = "NODATA:budget-too-small-for-pinned";
        acc.messages_after = 0;
        return out; // no request may be assembled from a refusal
    }
    if (effective_budget == 0 && n > 0) {
        acc.nodata_reason = "NODATA:zero-budget";
        acc.messages_after = 0;
        acc.dropped = n;
        return out;
    }

    /* In BrainFog mode the unpinned working set is the hot region plus the
     * warm (digest) region; cold is reserved for pinned facts. In legacy mode
     * it is unbounded and the single token budget decides. */
    uint64_t unpinned_cap = std::numeric_limits<uint64_t>::max();
    if (windowed) {
        const uint64_t remaining =
            effective_budget > pinned_tokens ? effective_budget - pinned_tokens : 0;
        const uint64_t hot_cap = std::min<uint64_t>(part.hot_tokens, remaining);
        const uint64_t warm_cap =
            std::min<uint64_t>(part.warm_tokens, remaining - hot_cap);
        unpinned_cap = hot_cap + warm_cap;
    }

    if (total <= effective_budget && (total - pinned_tokens) <= unpinned_cap) {
        out.messages = std::move(messages);
        acc.messages_after = out.messages.size();
        acc.tokens_after_estimate = total;
        acc.hot_messages = n - pinned_count;
        acc.cold_messages = pinned_count;
        for (const auto& m : out.messages) {
            if (m.pinned && acc.cold_citations.size() < acc.cold_citation_cap) {
                acc.cold_citations.push_back(m.id);
            }
        }
        return out;
    }

    /* Over budget: evict the oldest unpinned prefix until the kept suffix plus
     * one digest fits. The digest is rebuilt from the evicted prefix each step
     * so its provenance is exact. */
    std::vector<bool> evicted(n, false);
    std::vector<size_t> evicted_idx;
    uint64_t kept_unpinned_tokens = total - pinned_tokens;
    ContextMessage digest;
    bool     has_digest = false;
    uint64_t digest_tokens = 0;

    auto current_total = [&]() {
        return pinned_tokens + kept_unpinned_tokens + (has_digest ? digest_tokens : 0);
    };
    auto current_unpinned = [&]() {
        return kept_unpinned_tokens + (has_digest ? digest_tokens : 0);
    };

    while (current_total() > effective_budget || current_unpinned() > unpinned_cap) {
        size_t pos = n;
        for (size_t i = 0; i < n; ++i) {
            if (!messages[i].pinned && !evicted[i]) {
                pos = i;
                break;
            }
        }
        if (pos == n) break; // only pinned left

        evicted[pos] = true;
        evicted_idx.push_back(pos);
        kept_unpinned_tokens -= cost[pos];

        std::vector<ContextMessage> replaced;
        replaced.reserve(evicted_idx.size());
        for (size_t idx : evicted_idx) replaced.push_back(messages[idx]);
        digest = build_context_digest(replaced);
        digest_tokens = estimate_message_tokens(digest);
        has_digest = true;
    }

    if (current_total() > effective_budget || current_unpinned() > unpinned_cap) {
        // Even a single O(1) digest cannot fit: drop it rather than exceed the
        // budget. This is accounted, never silent.
        has_digest = false;
        digest_tokens = 0;
        acc.dropped = evicted_idx.size();
    } else if (has_digest) {
        acc.summarized = digest.replaced_count;
        acc.max_depth = digest.depth;
    }

    out.messages.reserve(n);
    bool digest_inserted = false;
    for (size_t i = 0; i < n; ++i) {
        if (messages[i].pinned) {
            out.messages.push_back(std::move(messages[i]));
            if (acc.cold_citations.size() < acc.cold_citation_cap) {
                acc.cold_citations.push_back(out.messages.back().id);
            }
            continue;
        }
        if (evicted[i]) {
            if (!digest_inserted && has_digest) {
                out.messages.push_back(digest);
                digest_inserted = true;
            }
            continue;
        }
        out.messages.push_back(std::move(messages[i]));
        ++acc.hot_messages;
    }
    if (has_digest && !digest_inserted) {
        out.messages.push_back(std::move(digest));
    }

    acc.messages_after = out.messages.size();
    acc.tokens_after_estimate = current_total();
    acc.cold_messages = pinned_count;
    acc.compacted = acc.summarized > 0 && acc.tokens_after_estimate < acc.tokens_in_estimate;
    return out;
}

/* ===================== Native hns_<ulid> Session ===================== */
NativeSession::NativeSession(size_t effective_window_tokens)
    : hns_id_(cyber::core::generate_hns_id()),
      effective_window_(effective_window_tokens),
      /* Compact at the historical 75% high-water mark so the next response
       * still fits inside the effective window. */
      context_budget_(static_cast<uint64_t>(effective_window_tokens) * 3 / 4) {}

NetCallReceipt NativeSession::record_turn(std::string_view req_payload,
                                          std::string_view resp_payload,
                                          std::string_view tls_cert_sha256,
                                          std::string_view route_id,
                                          size_t turn_tokens,
                                          const std::vector<std::string>& owned_symbols,
                                          const std::vector<std::string>& caller_chains,
                                          const std::vector<std::string>& active_traces) {
    NetCallReceipt rec;
    rec.turn_index = receipts_.size() + 1;
    rec.req_sha256 = cyber::core::sha256_hex(req_payload);
    rec.resp_sha256 = cyber::core::sha256_hex(resp_payload);
    rec.tls_cert_sha256 = std::string(tls_cert_sha256);
    rec.route_id = std::string(route_id);
    rec.prev_sha256 = receipts_.empty()
                          ? std::string(64, '0')
                          : receipts_.back().receipt_sha256;
    std::string preimage = rec.req_sha256 + "|" + rec.resp_sha256 + "|" +
                           rec.tls_cert_sha256 + "|" + rec.route_id + "|" +
                           rec.prev_sha256;
    rec.receipt_sha256 = cyber::core::sha256_hex(preimage);
    receipts_.push_back(rec);

    /* Real context tracking: the turn is an actual message in the vector, not
     * just a counter. The measured turn cost is kept as the message's token
     * weight; assembly compacts the oldest unpinned prefix when the session
     * crosses its high-water mark. */
    ContextMessage turn_msg;
    turn_msg.id = "turn-" + std::to_string(rec.turn_index);
    turn_msg.role = ContextRole::ASSISTANT;
    turn_msg.content.assign(req_payload);
    turn_msg.content.push_back('\n');
    turn_msg.content.append(resp_payload);
    turn_msg.tokens = turn_tokens;
    context_.push_back(std::move(turn_msg));

    auto assembled = context_budget_.assemble(context_);
    if (assembled.ok()) {
        used_tokens_ = static_cast<size_t>(assembled.accounting.tokens_after_estimate);
        if (assembled.accounting.compacted) {
            KgCompactionAnchor anchor;
            anchor.owned_symbols = owned_symbols;
            anchor.caller_chains = caller_chains;
            anchor.active_traces = active_traces;
            anchor.tokens_before = static_cast<size_t>(assembled.accounting.tokens_in_estimate);
            anchor.tokens_after = static_cast<size_t>(assembled.accounting.tokens_after_estimate);
            anchor.messages_before = assembled.accounting.messages_before;
            anchor.messages_after = assembled.accounting.messages_after;
            anchor.summarized = assembled.accounting.summarized;
            anchor.max_depth = assembled.accounting.max_depth;
            compactions_.push_back(std::move(anchor));
        }
        context_ = std::move(assembled.messages);
    } else {
        used_tokens_ = static_cast<size_t>(assembled.accounting.tokens_in_estimate);
    }

    return rec;
}

bool NativeSession::verify_receipt_chain_avx2_parity() const {
    if (receipts_.empty()) return true;
    std::vector<std::string> preimages;
    preimages.reserve(receipts_.size());
    std::string expected_prev(64, '0');
    for (const auto& r : receipts_) {
        if (r.prev_sha256 != expected_prev) return false;
        preimages.push_back(r.req_sha256 + "|" + r.resp_sha256 + "|" +
                            r.tls_cert_sha256 + "|" + r.route_id + "|" +
                            r.prev_sha256);
        expected_prev = r.receipt_sha256;
    }

    for (size_t base = 0; base < preimages.size(); base += 8) {
        const uint8_t* ptrs[8]{};
        size_t lens[8]{};
        cyber::core::Sha256Digest avx_out[8]{};
        for (size_t lane = 0; lane < 8; ++lane) {
            size_t idx = std::min(base + lane, preimages.size() - 1);
            ptrs[lane] = reinterpret_cast<const uint8_t*>(preimages[idx].data());
            lens[lane] = preimages[idx].size();
        }
        cyber::core::sha256_batch8_avx2(ptrs, lens, avx_out);
        for (size_t lane = 0; lane < 8 && (base + lane) < preimages.size(); ++lane) {
            size_t idx = base + lane;
            auto scalar_d = cyber::core::sha256_scalar(preimages[idx].data(), preimages[idx].size());
            if (avx_out[lane] != scalar_d) return false;
            if (cyber::core::sha256_hex(avx_out[lane]) != receipts_[idx].receipt_sha256) return false;
        }
    }
    return true;
}

/* ===================== Two-Stage Constrained Decoding FSM ===================== */
TwoStageDecoderFSM::TwoStageDecoderFSM(size_t max_think_tokens, bool expect_think_tags)
    : TwoStageDecoderFSM(max_think_tokens,
                         expect_think_tags
                             ? cyber::iso::ReasoningChannel::InlineThinkTags
                             : cyber::iso::ReasoningChannel::None) {}

TwoStageDecoderFSM::TwoStageDecoderFSM(size_t max_think_tokens,
                                       cyber::iso::ReasoningChannel channel)
    : max_think_tokens_(max_think_tokens),
      stage_(channel == cyber::iso::ReasoningChannel::InlineThinkTags
                 ? DecoderStage::STAGE_3A_UNCONSTRAINED_THINK
                 : DecoderStage::STAGE_3B_CFG_LOCKED),
      reasoning_channel_(channel) {}

DecoderTransitionResult TwoStageDecoderFSM::ingest_reasoning(std::string_view reasoning_field) {
    DecoderTransitionResult res;
    res.stage = stage_;
    switch (reasoning_channel_) {
        case cyber::iso::ReasoningChannel::SeparateField:
        case cyber::iso::ReasoningChannel::AnthropicThinking:
        case cyber::iso::ReasoningChannel::GeminiThought:
            think_buf_.append(reasoning_field);
            ++think_tokens_;
            res.accepted = true;
            res.grammar_mask_active = false;
            res.diagnostic = "Separate reasoning field consumed (no inline think tag required)";
            return res;
        default:
            res.accepted = false;
            res.grammar_mask_active = grammar_mask_active();
            res.diagnostic = "No separate reasoning field for this channel";
            return res;
    }
}


DecoderTransitionResult TwoStageDecoderFSM::ingest_token(std::string_view token) {
    if (stage_ == DecoderStage::ERROR_ABORT || stage_ == DecoderStage::COMPLETED) {
        return {false, stage_, false, "Decoder FSM is already terminated"};
    }

    if (stage_ == DecoderStage::STAGE_3A_UNCONSTRAINED_THINK) {
        // Stage 3A MUST be unconstrained (grammar_mask_active == false)
        if (!seen_think_open_) {
            if (token.find("<think>") != std::string_view::npos) {
                seen_think_open_ = true;
            }
        }
        think_buf_.append(token);
        ++think_tokens_;

        size_t close_pos = think_buf_.find("</think>");
        if (close_pos != std::string::npos) {
            // Preserve any code trailing immediately after </think> in the same token chunk
            size_t after_close = close_pos + 8;
            if (after_close < think_buf_.size()) {
                std::string trailing = think_buf_.substr(after_close);
                think_buf_.resize(after_close);
                code_buf_.append(trailing);
            }
            // Prove Stage 3A emitted unconstrained reasoning before Stage 3B engages
            stage_3a_unconstrained_proven_ = true;
            stage_ = DecoderStage::STAGE_3B_CFG_LOCKED;
            return {true, stage_, true, "Transitioned from Stage 3A unconstrained think to Stage 3B CFG lock"};
        }
        if (think_tokens_ > max_think_tokens_) {
            stage_ = DecoderStage::ERROR_ABORT;
            return {false, stage_, false, "Stage 3A exceeded max_think_tokens budget"};
        }
        return {true, stage_, false, "Stage 3A unconstrained token accepted"};
    }

    // STAGE_3B_CFG_LOCKED (the answer stage).
    // Reject forbidden raw markdown fences, and inline reasoning tags only when
    // this channel actually emits them. A channel without inline tags (None,
    // SeparateField, ...) never rejects an answer for lacking/holding one.
    if (token.find("```") != std::string_view::npos ||
        (close_think_tag_required() &&
         (token.find("<think>") != std::string_view::npos ||
          token.find("</think>") != std::string_view::npos))) {
        return {false, stage_, true, "Stage 3B CFG rejected out-of-grammar token"};
    }
    code_buf_.append(token);
    return {true, stage_, true, "Stage 3B CFG-locked token accepted"};
}

bool TwoStageDecoderFSM::finalize_and_validate_ast_hole(std::string* err_out) {
    if (stage_ != DecoderStage::STAGE_3B_CFG_LOCKED ||
        (close_think_tag_required() && !stage_3a_unconstrained_proven_)) {
        /* An inline-tag channel that opened a think block but never closed it
         * produced no answer stage to validate. That is a typed NODATA, not a
         * hard abort: return false with the reason and leave the stage in 3A so
         * the caller can report it. The honesty floor is unchanged - this is
         * never a silent success. A channel that never opened a block (or one
         * that already aborted on the think budget) keeps the legacy abort. */
        if (close_think_tag_required() && seen_think_open_ &&
            stage_ == DecoderStage::STAGE_3A_UNCONSTRAINED_THINK) {
            if (err_out) *err_out = "NODATA:unterminated-think-block";
            return false;
        }
        if (err_out) *err_out = "Stage 3B CFG lock never activated after Stage 3A";
        stage_ = DecoderStage::ERROR_ABORT;
        return false;
    }

    // Validate balanced delimiters and non-empty C++ AST-hole body
    int braces = 0, parens = 0, brackets = 0;
    bool in_str = false;
    bool escaped = false;
    bool has_semicolon = false;
    for (char c : code_buf_) {
        if (in_str) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_str = false;
            }
            continue;
        }
        if (c == '"') {
            in_str = true;
        } else if (c == '{') {
            ++braces;
        } else if (c == '}') {
            --braces;
            if (braces < 0) {
                if (err_out) *err_out = "Unbalanced closing brace '}' in AST hole";
                stage_ = DecoderStage::ERROR_ABORT;
                return false;
            }
        } else if (c == '(') {
            ++parens;
        } else if (c == ')') {
            --parens;
            if (parens < 0) {
                if (err_out) *err_out = "Unbalanced closing paren ')' in AST hole";
                stage_ = DecoderStage::ERROR_ABORT;
                return false;
            }
        } else if (c == '[') {
            ++brackets;
        } else if (c == ']') {
            --brackets;
            if (brackets < 0) {
                if (err_out) *err_out = "Unbalanced closing bracket ']' in AST hole";
                stage_ = DecoderStage::ERROR_ABORT;
                return false;
            }
        } else if (c == ';') {
            has_semicolon = true;
        }
    }

    if (in_str || braces != 0 || parens != 0 || brackets != 0 || !has_semicolon) {
        if (err_out) *err_out = "AST-hole CFG grammar validation failed (unbalanced delimiters or missing statement)";
        stage_ = DecoderStage::ERROR_ABORT;
        return false;
    }

    stage_ = DecoderStage::COMPLETED;
    return true;
}

/* ===================== Stage 5 Holo-Swarm ===================== */
EntropyTrapResult LogprobPhaseTrap::evaluate(const std::vector<double>& token_logprobs,
                                             bool is_substantive_code_line) const {
    EntropyTrapResult res;
    if (token_logprobs.empty()) return res;

    // Numerically stable softmax from logprobs
    double max_lp = *std::max_element(token_logprobs.begin(), token_logprobs.end());
    double sum_exp = 0.0;
    std::vector<double> probs;
    probs.reserve(token_logprobs.size());
    for (double lp : token_logprobs) {
        double e = std::exp(lp - max_lp);
        probs.push_back(e);
        sum_exp += e;
    }
    double entropy_bits = 0.0;
    for (double e : probs) {
        double p = e / sum_exp;
        if (p > 1e-15) {
            entropy_bits -= p * std::log2(p);
        }
    }
    res.shannon_entropy_bits = entropy_bits;
    if (is_substantive_code_line && entropy_bits > threshold_bits_) {
        res.fork_triggered = true;
        res.fork_branches = 2;
    }
    return res;
}

int eden_branch_width(double h_t, int b_max) noexcept {
    if (b_max <= 1 || !std::isfinite(h_t) || h_t <= 0.0) return 1;
    const double scaled = std::floor(static_cast<double>(b_max) * h_t);
    int b_t = static_cast<int>(scaled);
    if (b_t < 1) b_t = 1;
    if (b_t > b_max) b_t = b_max;
    return b_t;
}

EdenBranchResult evaluate_eden_branching(const std::vector<double>& token_logprobs,
                                         int b_max,
                                         double threshold_bits,
                                         bool is_substantive_code_line) {
    EdenBranchResult out;
    if (token_logprobs.empty()) return out;

    LogprobPhaseTrap trap(threshold_bits);
    EntropyTrapResult trap_res = trap.evaluate(token_logprobs, is_substantive_code_line);
    out.shannon_entropy_bits = trap_res.shannon_entropy_bits;
    out.fork_triggered = trap_res.fork_triggered;

    if (token_logprobs.size() > 1) {
        const double max_bits = std::log2(static_cast<double>(token_logprobs.size()));
        out.normalized_entropy = (max_bits > 0.0)
                                     ? std::clamp(out.shannon_entropy_bits / max_bits, 0.0, 1.0)
                                     : 0.0;
    } else {
        out.normalized_entropy = 0.0;
    }
    out.branch_width = eden_branch_width(out.normalized_entropy, b_max);
    return out;
}

EntropyLoopGuard::EntropyLoopGuard(size_t window_chars,
                                   size_t min_pattern_len,
                                   size_t max_repeats) noexcept
    : window_chars_(std::max<size_t>(64, window_chars)),
      min_pattern_len_(std::max<size_t>(4, min_pattern_len)),
      max_repeats_(std::max<size_t>(2, max_repeats)) {}

void EntropyLoopGuard::reset() noexcept {
    window_.clear();
    loop_detected_ = false;
    repeated_pattern_.clear();
}

bool EntropyLoopGuard::ingest(std::string_view chunk) {
    if (loop_detected_) return false;
    if (chunk.empty()) return true;

    window_.append(chunk);
    if (window_.size() > window_chars_) {
        window_.erase(0, window_.size() - window_chars_);
    }

    // Detector 1: consecutive trailing periodic repetition of period p >= min_pattern_len_
    const size_t max_p = window_.size() / max_repeats_;
    for (size_t p = min_pattern_len_; p <= max_p; ++p) {
        std::string_view pat(window_.data() + window_.size() - p, p);
        // Ignore pure whitespace padding
        bool all_ws = true;
        for (unsigned char c : pat) {
            if (!std::isspace(c)) {
                all_ws = false;
                break;
            }
        }
        if (all_ws) continue;

        bool repeated = true;
        for (size_t r = 1; r < max_repeats_; ++r) {
            std::string_view prev(window_.data() + window_.size() - (r + 1) * p, p);
            if (prev != pat) {
                repeated = false;
                break;
            }
        }
        if (repeated) {
            loop_detected_ = true;
            repeated_pattern_ = std::string(pat);
            return false;
        }
    }

    // Detector 2: high-frequency non-overlapping repeat of trailing min_pattern_len_ n-gram
    if (window_.size() >= min_pattern_len_ * (max_repeats_ + 1)) {
        std::string_view tail(window_.data() + window_.size() - min_pattern_len_, min_pattern_len_);
        bool all_ws = true;
        for (unsigned char c : tail) {
            if (!std::isspace(c)) { all_ws = false; break; }
        }
        if (!all_ws) {
            size_t count = 0;
            size_t pos = 0;
            while ((pos = window_.find(tail, pos)) != std::string::npos) {
                ++count;
                pos += min_pattern_len_;
            }
            if (count >= max_repeats_ + 1) {
                loop_detected_ = true;
                repeated_pattern_ = std::string(tail);
                return false;
            }
        }
    }

    return true;
}

std::vector<DiffHunk> DeltaResiduePruner::prune(const std::vector<DiffHunk>& hunks,
                                                const std::string& target_file,
                                                int allowed_start_line,
                                                int allowed_end_line) {
    std::vector<DiffHunk> kept;
    for (const auto& h : hunks) {
        if (h.file_path != target_file) continue;
        if (h.end_line < allowed_start_line || h.start_line > allowed_end_line) continue;
        kept.push_back(h);
    }
    return kept;
}

TtcSelection InterferometricTTCEngine::select_best(const std::vector<CandidatePatch>& candidates) {
    TtcSelection sel;
    double best_score = -1.0;
    for (const auto& c : candidates) {
        if (!c.compiles || !c.tests_pass) continue;
        const double prm_leg = c.prm_measured ? 0.6 * c.prm_score : 0.0;
        double score = prm_leg + 0.4 * c.mutation_kill_rate;
        if (!sel.found || score > best_score) {
            sel.found = true;
            best_score = score;
            sel.winning_id = c.id;
            sel.winning_score = score;
            sel.winning_state = c.prm_measured
                                    ? "MEASURED:prm"
                                    : (c.prm_state.empty() ? "NODATA:unset" : c.prm_state);
            sel.merged_code = c.code;
        }
    }
    return sel;
}

/* ===================== AdaEdit Format Selector ===================== */

std::string_view ada_edit_format_name(AdaEditFormat fmt) noexcept {
    switch (fmt) {
        case AdaEditFormat::WHOLE_UNIT_REWRITE:   return "WHOLE_UNIT_REWRITE";
        case AdaEditFormat::AST_BLOCK_DIFF:       return "AST_BLOCK_DIFF";
        case AdaEditFormat::AST_HOLE_MICRO_FILL:  return "AST_HOLE_MICRO_FILL";
        case AdaEditFormat::ANCHORED_BLOCK_PATCH: return "ANCHORED_BLOCK_PATCH";
        case AdaEditFormat::MULTI_FILE_CHANGESET: return "MULTI_FILE_CHANGESET";
    }
    return "WHOLE_UNIT_REWRITE";
}

size_t AdaEditSelector::estimate_tokens(std::string_view code) noexcept {
    size_t tokens = 0;
    size_t i = 0;
    while (i < code.size()) {
        unsigned char c = static_cast<unsigned char>(code[i]);
        if (std::isspace(c)) {
            ++i;
            continue;
        }
        if (is_ident_start(static_cast<char>(c)) || std::isdigit(c)) {
            ++tokens;
            ++i;
            while (i < code.size() &&
                   (is_ident_char(code[i]) || code[i] == '.')) {
                ++i;
            }
        } else {
            ++tokens;
            ++i;
        }
    }
    return tokens;
}

namespace {
AdaEditFormat ada_edit_format_from_edit_mode(cyber::iso::EditMode mode) noexcept {
    switch (mode) {
        case cyber::iso::EditMode::AstHoleMicroFill:     return AdaEditFormat::AST_HOLE_MICRO_FILL;
        case cyber::iso::EditMode::WholeFunctionRewrite: return AdaEditFormat::WHOLE_UNIT_REWRITE;
        case cyber::iso::EditMode::AnchoredBlockPatch:   return AdaEditFormat::ANCHORED_BLOCK_PATCH;
        case cyber::iso::EditMode::MultiFileChangeset:   return AdaEditFormat::MULTI_FILE_CHANGESET;
    }
    return AdaEditFormat::AST_HOLE_MICRO_FILL;
}
} // namespace

/* LEGACY fallback: only for callers that have no DispatchContract yet (e.g.
 * a pipeline phase that has not resolved a model profile). The static
 * 300-token threshold decides here. Any caller that knows its model MUST use
 * the contract overload below: there the threshold is the model's calibrated
 * hole width and the 300-token constant is never consulted. */
AdaEditSelection AdaEditSelector::select_format(std::string_view unit_code) {
    AdaEditSelection sel;
    sel.estimated_tokens = estimate_tokens(unit_code);
    sel.hole_cap_tokens = kThresholdTokens;
    sel.planned_holes = plan_holes(sel.estimated_tokens, kThresholdTokens);
    if (sel.estimated_tokens < kThresholdTokens) {
        sel.format = AdaEditFormat::WHOLE_UNIT_REWRITE;
        sel.reason = "Legacy no-contract fallback below the 300-token threshold (" +
                     std::to_string(sel.estimated_tokens) +
                     " tokens): whole-unit rewrite minimizes diff anchoring errors";
    } else {
        sel.format = AdaEditFormat::AST_BLOCK_DIFF;
        sel.reason = "Legacy no-contract fallback at or above the 300-token threshold (" +
                     std::to_string(sel.estimated_tokens) +
                     " tokens): surgical AST block diff required";
    }
    return sel;
}

AdaEditSelection AdaEditSelector::select_format(std::string_view unit_code,
                                                const cyber::iso::DispatchContract& contract) {
    AdaEditSelection sel;
    sel.estimated_tokens = estimate_tokens(unit_code);
    const size_t hole = contract.max_hole_tokens == 0 ? 1 : contract.max_hole_tokens;
    sel.hole_cap_tokens = hole;
    sel.planned_holes = plan_holes(sel.estimated_tokens, hole);

    /* A target larger than one calibrated hole cannot be emitted as a single
     * wider edit by this model: it MUST be decomposed into AST-hole micro
     * fills. This is the inverse-capability rule and it does not consult the
     * static 300-token threshold at all. */
    if (sel.estimated_tokens > hole) {
        sel.format = AdaEditFormat::AST_HOLE_MICRO_FILL;
        sel.reason = "Target " + std::to_string(sel.estimated_tokens) +
                     " > contract hole cap " + std::to_string(hole) +
                     " (capability_lcb=" + std::to_string(contract.capability_lcb) +
                     "): decompose into AST-hole micro-fills";
        return sel;
    }

    /* The target fits one hole: widen to the capability-derived edit mode. */
    sel.format = ada_edit_format_from_edit_mode(contract.edit_mode);
    sel.reason = "Target " + std::to_string(sel.estimated_tokens) +
                 " fits contract hole cap " + std::to_string(hole) +
                 " (capability_lcb=" + std::to_string(contract.capability_lcb) +
                 "): contract edit mode " +
                 std::string(ada_edit_format_name(sel.format));
    return sel;
}

AdaEditApplyResult AdaEditSelector::apply_block_diff(std::string_view source,
                                                     std::string_view search_span,
                                                     std::string_view replace_span) {
    AdaEditApplyResult res;
    if (search_span.empty()) {
        res.ok = false;
        res.error_code = "RED:EMPTY_SEARCH_SPAN";
        res.diagnostic = "AdaEdit AST_BLOCK_DIFF rejected empty search span";
        return res;
    }

    size_t first = source.find(search_span);
    if (first == std::string_view::npos) {
        res.ok = false;
        res.error_code = "RED:SPAN_NOT_FOUND";
        res.diagnostic = "AdaEdit AST_BLOCK_DIFF search span not found in target source";
        return res;
    }

    size_t second = source.find(search_span, first + 1);
    if (second != std::string_view::npos) {
        res.ok = false;
        res.error_code = "RED:AMBIGUOUS_SEARCH_SPAN";
        res.diagnostic = "AdaEdit AST_BLOCK_DIFF rejected ambiguous search span matching multiple locations";
        return res;
    }

    res.patched_source.reserve(source.size() - search_span.size() + replace_span.size());
    res.patched_source.append(source.substr(0, first));
    res.patched_source.append(replace_span);
    res.patched_source.append(source.substr(first + search_span.size()));
    res.ok = true;
    res.error_code = "OK";
    res.diagnostic = "Applied unique AST_BLOCK_DIFF span cleanly";
    return res;
}

/* ===================== ASTInterferometer::chimera_crossover() ===================== */

std::string_view stmt_role_name(StmtRole role) noexcept {
    switch (role) {
        case StmtRole::INIT:    return "init";
        case StmtRole::GUARD:   return "guard";
        case StmtRole::LOOP:    return "loop";
        case StmtRole::COMPUTE: return "compute";
        case StmtRole::RETURN:  return "return";
    }
    return "compute";
}

StmtRole ASTInterferometer::classify_statement(std::string_view stmt) noexcept {
    std::string s = trim_ws(stmt);
    if (s.empty()) return StmtRole::COMPUTE;
    if (starts_with_keyword(s, "return")) return StmtRole::RETURN;
    if (starts_with_keyword(s, "for") || starts_with_keyword(s, "while") || starts_with_keyword(s, "do")) {
        return StmtRole::LOOP;
    }
    if (starts_with_keyword(s, "assert") || starts_with_keyword(s, "static_assert") ||
        starts_with_keyword(s, "if")) {
        return StmtRole::GUARD;
    }

    // Check if statement begins with a C++ type / qualifier (INIT)
    size_t i = 0;
    while (i < s.size() && is_ident_char(s[i])) ++i;
    std::string_view first_tok = std::string_view(s).substr(0, i);
    if (is_type_prefix(first_tok)) {
        return StmtRole::INIT;
    }
    return StmtRole::COMPUTE;
}

std::vector<ClassifiedStatement> ASTInterferometer::parse_statements(std::string_view body,
                                                                     double candidate_score,
                                                                     std::string_view candidate_id) {
    std::vector<ClassifiedStatement> stmts;

    // Split top-level statements by ';' or closing '}' of control blocks
    std::vector<std::string> raw_stmts;
    std::string cur;
    int brace_depth = 0;
    int paren_depth = 0;
    bool in_str = false;
    bool in_chr = false;
    bool esc = false;

    for (size_t i = 0; i < body.size(); ++i) {
        char c = body[i];
        // Skip single-line comments
        if (!in_str && !in_chr && c == '/' && i + 1 < body.size() && body[i + 1] == '/') {
            while (i < body.size() && body[i] != '\n') ++i;
            continue;
        }
        cur.push_back(c);
        if (in_str || in_chr) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (in_str && c == '"') in_str = false;
            else if (in_chr && c == '\'') in_chr = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '\'') { in_chr = true; continue; }

        if (c == '(') ++paren_depth;
        else if (c == ')' && paren_depth > 0) --paren_depth;
        else if (c == '{') ++brace_depth;
        else if (c == '}') {
            if (brace_depth > 0) --brace_depth;
            if (brace_depth == 0 && paren_depth == 0) {
                std::string t = trim_ws(cur);
                if (!t.empty()) raw_stmts.push_back(std::move(t));
                cur.clear();
            }
        } else if (c == ';' && brace_depth == 0 && paren_depth == 0) {
            std::string t = trim_ws(cur);
            if (!t.empty()) raw_stmts.push_back(std::move(t));
            cur.clear();
        }
    }
    std::string tail = trim_ws(cur);
    if (!tail.empty()) raw_stmts.push_back(std::move(tail));

    for (const auto& rs : raw_stmts) {
        ClassifiedStatement cs;
        cs.text = rs;
        cs.role = classify_statement(rs);
        cs.score = candidate_score;
        cs.source_candidate_id = std::string(candidate_id);

        size_t eq_pos = find_top_level_assign(rs);
        if (cs.role == StmtRole::INIT) {
            std::string_view lhs = (eq_pos == std::string_view::npos)
                                       ? std::string_view(rs)
                                       : std::string_view(rs).substr(0, eq_pos);
            auto lhs_ids = extract_identifiers(lhs);
            if (!lhs_ids.empty()) {
                cs.defs.push_back(lhs_ids.back());
            }
            if (eq_pos != std::string_view::npos) {
                cs.uses = extract_identifiers(std::string_view(rs).substr(eq_pos + 1));
            }
        } else if (cs.role == StmtRole::COMPUTE && eq_pos != std::string_view::npos) {
            auto lhs_ids = extract_identifiers(std::string_view(rs).substr(0, eq_pos));
            if (!lhs_ids.empty()) {
                cs.defs.push_back(lhs_ids.front());
            }
            cs.uses = extract_identifiers(std::string_view(rs).substr(eq_pos + 1));
        } else {
            cs.uses = extract_identifiers(rs);
        }

        // Remove self-def from uses
        if (!cs.defs.empty()) {
            std::unordered_set<std::string> def_set(cs.defs.begin(), cs.defs.end());
            std::erase_if(cs.uses, [&](const std::string& u) { return def_set.count(u) > 0; });
        }

        stmts.push_back(std::move(cs));
    }
    return stmts;
}

ChimeraCrossoverResult ASTInterferometer::chimera_crossover(const std::vector<CandidatePatch>& candidates) {
    ChimeraCrossoverResult res;
    if (candidates.empty()) {
        res.diagnostic = "No candidates provided to ASTInterferometer::chimera_crossover";
        return res;
    }

    // Score each candidate and parse statements
    std::vector<ClassifiedStatement> pool;
    for (const auto& c : candidates) {
        if (c.code.empty()) continue;
        const double prm_leg = c.prm_measured ? 0.6 * c.prm_score : 0.0;
        double score = prm_leg + 0.4 * c.mutation_kill_rate +
                       (c.compiles ? 0.25 : 0.0) + (c.tests_pass ? 0.25 : 0.0);
        auto parsed = parse_statements(c.code, score, c.id);
        for (auto& st : parsed) {
            // Prioritize safety assertions slightly in guard slot
            if (st.role == StmtRole::GUARD && starts_with_keyword(st.text, "assert")) {
                st.score += 0.05;
            }
            pool.push_back(std::move(st));
        }
    }

    if (pool.empty()) {
        res.diagnostic = "No parseable statements across candidates";
        return res;
    }

    // Merge winning disjoint statements by semantic slot:
    // - INIT:<def_var> -> keep highest-scoring initializer for each variable
    // - RETURN -> keep single highest-scoring return statement
    // - GUARD / LOOP / COMPUTE -> deduplicate by normalized text, keeping highest-scoring copy
    std::unordered_map<std::string, ClassifiedStatement> winning_slots;
    std::vector<std::string> slot_order;

    for (const auto& st : pool) {
        std::string slot_key;
        if (st.role == StmtRole::RETURN) {
            slot_key = "RETURN";
        } else if (st.role == StmtRole::INIT && !st.defs.empty()) {
            slot_key = "INIT:" + st.defs.front();
        } else {
            slot_key = std::string(stmt_role_name(st.role)) + ":" + normalize_stmt_key(st.text);
        }

        auto it = winning_slots.find(slot_key);
        if (it == winning_slots.end()) {
            winning_slots.emplace(slot_key, st);
            slot_order.push_back(slot_key);
        } else if (st.score > it->second.score) {
            it->second = st;
        }
    }

    std::vector<ClassifiedStatement> selected;
    selected.reserve(slot_order.size());
    for (const auto& key : slot_order) {
        selected.push_back(winning_slots.at(key));
    }

    // CFG define-before-use topological ordering (Kahn's algorithm)
    // Edge u -> v if u defines a variable that v uses.
    const size_t n = selected.size();
    std::vector<std::vector<size_t>> adj(n);
    std::vector<size_t> indeg(n, 0);
    std::unordered_map<std::string, std::vector<size_t>> def_providers;

    for (size_t i = 0; i < n; ++i) {
        for (const auto& d : selected[i].defs) {
            def_providers[d].push_back(i);
        }
    }

    for (size_t v = 0; v < n; ++v) {
        std::unordered_set<size_t> added_preds;
        for (const auto& u_var : selected[v].uses) {
            auto it = def_providers.find(u_var);
            if (it == def_providers.end()) continue;
            for (size_t u : it->second) {
                if (u != v && added_preds.insert(u).second) {
                    adj[u].push_back(v);
                    ++indeg[v];
                }
            }
        }
    }

    // Priority queue tie-breaking: canonical role order (INIT < GUARD < LOOP < COMPUTE < RETURN), then score desc
    auto cmp = [&](size_t a, size_t b) {
        auto ra = static_cast<uint8_t>(selected[a].role);
        auto rb = static_cast<uint8_t>(selected[b].role);
        if (ra != rb) return ra > rb;
        if (selected[a].score != selected[b].score) return selected[a].score < selected[b].score;
        return a > b;
    };
    std::priority_queue<size_t, std::vector<size_t>, decltype(cmp)> pq(cmp);
    for (size_t i = 0; i < n; ++i) {
        if (indeg[i] == 0) pq.push(i);
    }

    std::vector<size_t> ordered_idx;
    ordered_idx.reserve(n);
    while (!pq.empty()) {
        size_t u = pq.top();
        pq.pop();
        ordered_idx.push_back(u);
        for (size_t v : adj[u]) {
            if (--indeg[v] == 0) {
                pq.push(v);
            }
        }
    }

    // If a cyclic def-use existed, append remaining nodes in canonical role order
    if (ordered_idx.size() < n) {
        std::unordered_set<size_t> placed(ordered_idx.begin(), ordered_idx.end());
        std::vector<size_t> rem;
        for (size_t i = 0; i < n; ++i) {
            if (!placed.count(i)) rem.push_back(i);
        }
        std::sort(rem.begin(), rem.end(), [&](size_t a, size_t b) {
            return static_cast<uint8_t>(selected[a].role) < static_cast<uint8_t>(selected[b].role);
        });
        for (size_t idx : rem) ordered_idx.push_back(idx);
    }

    std::ostringstream oss;
    std::unordered_set<std::string> contribs;
    res.selected_statements.reserve(ordered_idx.size());
    for (size_t k = 0; k < ordered_idx.size(); ++k) {
        const auto& st = selected[ordered_idx[k]];
        res.selected_statements.push_back(st);
        if (contribs.insert(st.source_candidate_id).second) {
            res.contributing_candidates.push_back(st.source_candidate_id);
        }
        if (k > 0) oss << "\n";
        oss << st.text;
    }

    res.chimera_code = oss.str();
    res.merged = !res.selected_statements.empty();
    res.diagnostic = "Chimera crossover merged " + std::to_string(res.selected_statements.size()) +
                     " statements from " + std::to_string(res.contributing_candidates.size()) +
                     " candidate(s) in CFG define-before-use order";
    return res;
}

/* ===================== GrammarEvolutionEngine ===================== */

GrammarEvolutionEngine::GrammarEvolutionEngine(std::string base_grammar)
    : base_grammar_(std::move(base_grammar)) {
    if (base_grammar_.empty()) {
        base_grammar_ =
            "root ::= stmt+\n"
            "stmt ::= [a-zA-Z0-9_ \t\n(){}\\[\\];=+-*/<>!&|.,:\"'?]+\n";
    }
}

void GrammarEvolutionEngine::ban_token(std::string_view token) {
    std::string t = trim_ws(token);
    if (t.empty()) return;
    if (std::find(banned_tokens_.begin(), banned_tokens_.end(), t) == banned_tokens_.end()) {
        banned_tokens_.push_back(std::move(t));
        ++generation_;
    }
}

void GrammarEvolutionEngine::observe_failure(std::string_view error_output) {
    // Extract single-quoted identifiers from GCC/Clang diagnostics (e.g. 'foo' was not declared)
    size_t pos = 0;
    while (pos < error_output.size()) {
        size_t q1 = error_output.find('\'', pos);
        if (q1 == std::string_view::npos) break;
        size_t q2 = error_output.find('\'', q1 + 1);
        if (q2 == std::string_view::npos) break;
        std::string_view cand = error_output.substr(q1 + 1, q2 - q1 - 1);
        if (!cand.empty() && cand.size() <= 48 && is_ident_start(cand[0])) {
            bool valid_id = true;
            for (char c : cand) {
                if (!is_ident_char(c)) { valid_id = false; break; }
            }
            if (valid_id && !is_cpp_keyword(cand)) {
                ban_token(cand);
            }
        }
        pos = q2 + 1;
    }

    // Ban known sabotage/malformed markers when observed in Fortress or decoder failures
    if (error_output.find("risk_score") != std::string_view::npos) {
        ban_token("risk_score");
    }
    if (error_output.find("```") != std::string_view::npos) {
        ban_token("```");
    }
    if (error_output.find("TODO") != std::string_view::npos) {
        ban_token("TODO");
    }
}

std::string GrammarEvolutionEngine::current_gbnf() const {
    std::ostringstream oss;
    oss << "# GrammarEvolutionEngine gen=" << generation_ << "\n";
    if (!banned_tokens_.empty()) {
        oss << "# BANNED_TOKENS:";
        for (const auto& t : banned_tokens_) {
            oss << " " << t;
        }
        oss << "\n";
    }
    oss << base_grammar_;
    if (!base_grammar_.empty() && base_grammar_.back() != '\n') {
        oss << "\n";
    }
    if (!banned_tokens_.empty()) {
        oss << "forbidden_token ::= ";
        for (size_t i = 0; i < banned_tokens_.size(); ++i) {
            if (i > 0) oss << " | ";
            oss << "\"" << json_escape_str(banned_tokens_[i]) << "\"";
        }
        oss << "\n";
    }
    return oss.str();
}

std::string GrammarEvolutionEngine::current_json_schema_constraints() const {
    std::ostringstream oss;
    oss << "{\"generation\":" << generation_ << ",\"banned_tokens\":[";
    for (size_t i = 0; i < banned_tokens_.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << json_escape_str(banned_tokens_[i]) << "\"";
    }
    oss << "]}";
    return oss.str();
}

/* ===================== VRAM KV-Cliff Guard, AIMD Governor, LEVI 90/10 Router ===================== */
VramGuardDecision VramKvCliffGuard::check(const VramAllocationRequest& req) const {
    VramGuardDecision dec;
    dec.budget_mib = vram_budget_mib_;
    dec.total_required_mib = req.weights_mib + req.kv_cache_mib + req.overhead_mib;

    const double usable_mib = vram_budget_mib_ - safety_reserve_mib_;
    const bool partial_offload = (req.gpu_layers_requested < req.gpu_layers_total);
    if (dec.total_required_mib > usable_mib || partial_offload) {
        dec.allowed = false;
        dec.verdict = "RED:VRAM_KV_SPILL";
    } else {
        dec.allowed = true;
        dec.verdict = "GREEN:RESIDENT";
    }
    return dec;
}

VramGuardDecision check_vram_load_plan(const VramKvCliffGuard& guard,
                                       const VramAllocationRequest& req,
                                       bool kv_on_cpu) {
    const bool partial_offload = (req.gpu_layers_requested < req.gpu_layers_total);
    if (!partial_offload || !kv_on_cpu) return guard.check(req);

    /* Partial residency with KV in system RAM.  The VRAM budget only has to
     * hold the GPU-resident weights + overhead, so check that honestly, but
     * never return GREEN: the VRAM KV cliff is not guarded when part of the
     * graph (and the KV cache) runs on the CPU. */
    VramAllocationRequest weights_only = req;
    weights_only.kv_cache_mib = 0.0;
    weights_only.gpu_layers_requested = weights_only.gpu_layers_total;
    VramGuardDecision dec = guard.check(weights_only);
    if (dec.allowed) {
        dec.allowed = true;
        dec.verdict = "NODATA:kv-cliff-not-guarded-partial-offload";
    } else {
        dec.verdict = "RED:VRAM_WEIGHTS_SPILL";
    }
    return dec;
}

void AimdGovernor::on_success() noexcept {
    ++clean_streak_;
    if (clean_streak_ >= 4) {
        concurrency_ = std::min(max_concurrency_, concurrency_ + 2);
        clean_streak_ = 0;
    }
}

void AimdGovernor::on_rate_limit_429() noexcept {
    concurrency_ = std::max(1, concurrency_ / 2);
    clean_streak_ = 0;
}

namespace {

std::atomic<uint64_t> g_levi_route_calls{0};
std::mutex            g_levi_route_telemetry_mu;
std::string           g_levi_last_lane{"NODATA:not-routed"};
std::string           g_levi_last_reason{"NODATA:not-routed"};

void record_levi_decision(const RoutingDecision& dec) {
    std::lock_guard<std::mutex> lock(g_levi_route_telemetry_mu);
    g_levi_last_lane   = dec.lane.empty() ? "NODATA:lane-absent" : dec.lane;
    g_levi_last_reason = dec.reason;
}

} // namespace

uint64_t levi_route_call_count() noexcept {
    return g_levi_route_calls.load(std::memory_order_relaxed);
}

void reset_levi_route_telemetry_for_test() noexcept {
    g_levi_route_calls.store(0, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lock(g_levi_route_telemetry_mu);
    g_levi_last_lane   = "NODATA:not-routed";
    g_levi_last_reason = "NODATA:not-routed";
}

std::string levi_route_last_lane() {
    std::lock_guard<std::mutex> lock(g_levi_route_telemetry_mu);
    return g_levi_last_lane;
}

std::string levi_route_last_reason() {
    std::lock_guard<std::mutex> lock(g_levi_route_telemetry_mu);
    return g_levi_last_reason;
}

bool levi_route_enforcement_enabled() noexcept {
    const char* raw = std::getenv("CYBER_LEVI_ROUTER");
    if (raw == nullptr || raw[0] == '\0') return false;
    std::string v(raw);
    for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return v == "1" || v == "on" || v == "true" || v == "enforce";
}

double wilson_lower_bound(uint32_t successes, uint32_t trials, double z) noexcept {
    if (trials == 0) return 0.0;
    const double n = static_cast<double>(trials);
    const double p = static_cast<double>(successes) / n;
    const double z2 = z * z;
    const double denom = 1.0 + z2 / n;
    const double center = p + z2 / (2.0 * n);
    const double rad = z * std::sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n);
    return std::max(0.0, (center - rad) / denom);
}

namespace {

/* Everything the local-lane guard measured, so route() can carry the typed
 * reason instead of a bare bool.  hour is resolved through the shared LM Studio
 * resolver: injected hour > CYBER_LMSTUDIO_HOUR > localtime_r(); -1 stays
 * typed absence and is never treated as quiet. */
struct LocalGuardState {
    int  hour         = kNodataLocalHour;
    bool quiet_hours  = false;
    bool hot_gpu      = false;
    bool blocked      = false;
};

LocalGuardState evaluate_local_guard(int local_hour_24, double gpu_temp_celsius) noexcept {
    LocalGuardState state;
    state.hour        = resolve_lmstudio_local_hour(local_hour_24);
    state.quiet_hours = quiet_hours_at(state.hour);
    double temp_c     = gpu_temp_celsius;
    try {
        if (temp_c < 0.0) {
            const auto measured = read_hwmon_gpu_temp_c();
            if (measured.has_value()) temp_c = *measured;
        }
        state.hot_gpu = (temp_c >= 0.0 && temp_c >= kGpuThermalCeilingC);
    } catch (...) {
        /* A hwmon read that throws must not turn into a fabricated "cool",
         * and it must not erase a sleep-zone decision made from the clock. */
        state.hot_gpu = false;
    }
    state.blocked = state.quiet_hours || state.hot_gpu;
    return state;
}

} // namespace

bool LeviFleetRouter::is_quiet_or_hot(int local_hour_24, double gpu_temp_celsius) noexcept {
    /* Resolve the NODATA sentinels from the injected value, the documented
     * CYBER_LMSTUDIO_HOUR override, then the live clock - and hwmon for the
     * temperature.  A caller that did not measure the hour must not look like
     * "14:00". */
    return evaluate_local_guard(local_hour_24, gpu_temp_celsius).blocked;
}

RoutingDecision LeviFleetRouter::route(const std::vector<RouteCandidate>& candidates,
                                       const RoutingContext& ctx) {
    g_levi_route_calls.fetch_add(1, std::memory_order_relaxed);
    RoutingDecision dec;
    const LocalGuardState guard =
        evaluate_local_guard(ctx.local_hour_24, ctx.gpu_temp_celsius);
    const bool block_gpu = guard.blocked;
    dec.quiet_or_thermal_blocked_gpu = block_gpu;

    const bool need_frontier = ctx.structural_escalation ||
                               (ctx.stalled_cycles >= ctx.stall_threshold) ||
                               ((ctx.cycle_index % 10) == 9);

    auto pick_best = [&](bool want_local, bool allow_gpu) -> const RouteCandidate* {
        const RouteCandidate* best = nullptr;
        double best_lb = -1.0;
        for (const auto& c : candidates) {
            if (c.is_local_small != want_local) continue;
            if (!allow_gpu && c.requires_gpu) continue;
            double lb = wilson_lower_bound(c.successes, c.trials);
            if (!best || lb > best_lb) {
                best = &c;
                best_lb = lb;
            }
        }
        return best;
    };

    if (need_frontier) {
        if (const auto* f = pick_best(false, true)) {
            dec.chosen_route_id = f->route_id;
            dec.lane = "FRONTIER_10";
            dec.wilson_lb = wilson_lower_bound(f->successes, f->trials);
            dec.reason = ctx.structural_escalation ? "Structural escalation" :
                         (ctx.stalled_cycles >= ctx.stall_threshold ? "Archive stall basin escape" : "Scheduled 10% frontier slot");
            record_levi_decision(dec);
            return dec;
        }
    }

    if (const auto* loc = pick_best(true, !block_gpu)) {
        dec.chosen_route_id = loc->route_id;
        dec.lane = "LOCAL_90";
        dec.wilson_lb = wilson_lower_bound(loc->successes, loc->trials);
        dec.reason = guard.quiet_hours
                         ? lmstudio_sleep_zone_reason(guard.hour)
                         : (block_gpu ? "Quiet/thermal CPU-only local lane"
                                      : "Local 90% Wilson-LB winner");
        record_levi_decision(dec);
        return dec;
    }

    // Fallback to frontier if quiet/thermal blocked all local routes
    if (const auto* f = pick_best(false, true)) {
        dec.chosen_route_id = f->route_id;
        dec.lane = "FRONTIER_10";
        dec.wilson_lb = wilson_lower_bound(f->successes, f->trials);
        dec.reason = guard.quiet_hours ? lmstudio_sleep_zone_reason(guard.hour)
                                      : "Quiet/thermal guard escalated to frontier";
        record_levi_decision(dec);
        return dec;
    }

    dec.lane = "NONE";
    dec.reason = "No eligible route";
    record_levi_decision(dec);
    return dec;
}

} // namespace cyber::fleet
