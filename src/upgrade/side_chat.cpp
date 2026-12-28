#include "cyber/upgrade.hpp"
#include "cyber/side_chat.hpp"
#include "cyber/conversation.hpp"
#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace cyber::upgrade {

namespace {

using cyber::control::Anchor;
using cyber::control::ConductorIntent;
using cyber::control::ConversationStore;
using cyber::control::Decomposition;
using cyber::control::FileIntentSink;
using cyber::control::GroundedSentence;
using cyber::control::RenderClass;
using cyber::control::Role;
using cyber::control::Turn;

/* ---------------------------------------------------------------------------
 * Small deterministic string helpers
 * ------------------------------------------------------------------------- */

std::string to_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string trim(std::string_view s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

bool has_word(std::string_view low, std::string_view word) {
    size_t pos = 0;
    while ((pos = low.find(word, pos)) != std::string_view::npos) {
        const bool left  = pos == 0 || !std::isalnum(static_cast<unsigned char>(low[pos - 1]));
        const size_t end = pos + word.size();
        const bool right = end >= low.size() ||
                           !std::isalnum(static_cast<unsigned char>(low[end]));
        if (left && right) return true;
        pos = end;
    }
    return false;
}

int hex_val(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool is_hex64(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (hex_val(c) < 0) return false;
    }
    return true;
}

std::string strip_punct(std::string_view s) {
    static constexpr std::string_view kPunct = ".,;:()[]{}<>\"'`!?";
    size_t b = 0;
    size_t e = s.size();
    while (b < e && kPunct.find(s[b]) != std::string_view::npos) ++b;
    while (e > b && kPunct.find(s[e - 1]) != std::string_view::npos) --e;
    return std::string(s.substr(b, e - b));
}

/* Remove sentence terminators from free text so a claim stays inside one
 * sentence and its anchor marker is never stranded in a following fragment. */
std::string sanitize_text(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '\n' || c == '\r' || c == '\t') {
            out.push_back(' ');
            continue;
        }
        if ((c == '.' || c == '!' || c == '?') &&
            (i + 1 == s.size() || std::isspace(static_cast<unsigned char>(s[i + 1])))) {
            out.push_back(' ');
            continue;
        }
        out.push_back(c);
    }
    return trim(out);
}

/* ---------------------------------------------------------------------------
 * Anchor codecs
 * ------------------------------------------------------------------------- */

std::string anchor_key(Anchor::Kind kind, std::string_view value) {
    return std::to_string(static_cast<int>(kind)) + ":" + std::string(value);
}

std::string anchor_to_string(const Anchor& a) {
    switch (a.kind) {
        case Anchor::Kind::ReceiptSha: return "receipt:" + a.value;
        case Anchor::Kind::FileLine:   return "file:" + a.value;
        case Anchor::Kind::KgNode:     return "kg:" + a.value;
    }
    return {};
}

std::optional<Anchor> parse_anchor_string(std::string_view s) {
    if (s.rfind("receipt:", 0) == 0) return Anchor{Anchor::Kind::ReceiptSha, std::string(s.substr(8))};
    if (s.rfind("file:", 0) == 0)    return Anchor{Anchor::Kind::FileLine, std::string(s.substr(5))};
    if (s.rfind("kg:", 0) == 0)      return Anchor{Anchor::Kind::KgNode, std::string(s.substr(3))};
    return std::nullopt;
}

std::string anchor_marker(const Anchor& a) {
    switch (a.kind) {
        case Anchor::Kind::ReceiptSha: return "[anchor:receipt:" + a.value + "]";
        case Anchor::Kind::FileLine:   return "[anchor:file:" + a.value + "]";
        case Anchor::Kind::KgNode:     return "[anchor:kg:" + a.value + "]";
    }
    return {};
}

/* The resolver only ever knows sources this session actually ingested. An
 * unknown anchor resolves to nullopt and therefore grounds to NODATA. */
class SourceResolver final : public cyber::control::AnchorResolver {
public:
    void add(Anchor a, std::string label) {
        map_[anchor_key(a.kind, a.value)] = std::move(label);
    }

    std::optional<std::string> resolve(const Anchor& a) const override {
        const auto it = map_.find(anchor_key(a.kind, a.value));
        if (it == map_.end()) return std::nullopt;
        return it->second;
    }

private:
    std::unordered_map<std::string, std::string> map_;
};

struct RenderedGrounding {
    std::string              body;
    std::vector<std::string> citations;
    std::string              status_code = "NODATA:no-answer";
    bool                     has_fact    = false;
};

std::string reason_token(std::string_view text) {
    if (text.rfind("NODATA:", 0) != 0) return {};
    const size_t sp = text.find(' ', 7);
    const std::string_view raw =
        text.substr(0, sp == std::string_view::npos ? text.size() : sp);
    size_t end = raw.size();
    while (end > 0 && (raw[end - 1] == '.' || raw[end - 1] == ',' ||
                       raw[end - 1] == ';' || raw[end - 1] == ':')) {
        --end;
    }
    return std::string(raw.substr(0, end));
}

/* Runs the canonical grounding classifier over raw text carrying inline
 * anchors, then renders one line per typed sentence. */
RenderedGrounding render_grounded(const std::string& raw, const SourceResolver& resolver) {
    RenderedGrounding out;
    std::ostringstream body;
    std::string first_nodata;
    bool emitted = false;

    for (const GroundedSentence& gs : cyber::control::ground(raw, resolver)) {
        emitted = true;
        std::string line;
        switch (gs.cls) {
            case RenderClass::Fact:
                line = "FACT: " + gs.text;
                out.has_fact = true;
                for (const Anchor& a : gs.anchors) {
                    const std::string s = anchor_to_string(a);
                    if (std::find(out.citations.begin(), out.citations.end(), s) ==
                        out.citations.end()) {
                        out.citations.push_back(s);
                    }
                }
                break;
            case RenderClass::Inference:
                line = "INFERENCE: " + gs.text;
                break;
            case RenderClass::Hypothesis:
                line = "HYPOTHESIS: " + gs.text;
                break;
            case RenderClass::NoData: {
                const std::string reason = reason_token(gs.text);
                if (!reason.empty()) {
                    line = gs.text;
                    if (first_nodata.empty()) first_nodata = reason;
                } else {
                    line = "NODATA:" + gs.reason;
                    if (!gs.text.empty()) line += " " + gs.text;
                    if (first_nodata.empty()) first_nodata = "NODATA:" + gs.reason;
                }
                break;
            }
        }
        body << line << '\n';
    }

    out.body = body.str();
    if (!emitted) {
        out.status_code = "NODATA:no-answer";
    } else if (!first_nodata.empty()) {
        out.status_code = first_nodata;
    } else {
        out.status_code = out.has_fact ? "OK" : "NODATA:no-fact";
    }
    return out;
}

/* ---------------------------------------------------------------------------
 * Reference scanning (pronoun / ellipsis resolution)
 * ------------------------------------------------------------------------- */

bool looks_like_task_id(std::string_view t) {
    return t.rfind("TASK-", 0) == 0 || t.rfind("T-", 0) == 0 ||
           t.rfind("task:", 0) == 0;
}

bool looks_like_file_ref(std::string_view t) {
    return t.find('/') != std::string_view::npos &&
           t.find('.') != std::string_view::npos;
}

std::vector<std::string> extract_referents(std::string_view text) {
    std::vector<std::string> tasks;
    std::vector<std::string> other;
    auto push = [](std::vector<std::string>& v, const std::string& s) {
        if (std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s);
    };

    std::string cur;
    auto flush = [&]() {
        if (cur.empty()) return;
        const std::string tok = strip_punct(cur);
        cur.clear();
        if (tok.empty()) return;
        if (looks_like_task_id(tok)) {
            push(tasks, tok.rfind("task:", 0) == 0 ? tok.substr(5) : tok);
        } else if (is_hex64(tok)) {
            push(other, "receipt:" + tok);
        } else if (looks_like_file_ref(tok)) {
            push(other, "file:" + tok);
        } else if (tok.rfind("cid:", 0) == 0) {
            push(other, "kg:" + tok.substr(4));
        }
    };
    for (char c : text) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            flush();
        } else {
            cur.push_back(c);
        }
    }
    flush();

    /* Task ids are the primary referent; other anchors only when no task is
     * named, so a receipt/file in a failure answer never manufactures
     * ambiguity. */
    return tasks.empty() ? other : tasks;
}

struct ReferentScan {
    std::vector<std::string> candidates;
    bool                     ambiguous = false;
};

/* Scans operator turns only, newest first. The first operator turn that names
 * a referent decides: two or more distinct referents in it is ambiguity. */
ReferentScan scan_operator_referents(const std::vector<ChatTurnView>& views) {
    for (auto it = views.rbegin(); it != views.rend(); ++it) {
        if (it->role != "OPERATOR") continue;
        std::vector<std::string> cands = extract_referents(it->text);
        if (cands.empty()) continue;
        ReferentScan out;
        out.candidates = std::move(cands);
        out.ambiguous  = out.candidates.size() >= 2;
        return out;
    }
    return {};
}

std::vector<std::string> tokenize_lower(std::string_view text) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : text) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' ||
            c == '/' || c == '.' || c == ':') {
            cur.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        } else if (!cur.empty()) {
            out.push_back(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

bool is_stopword(std::string_view w) {
    static constexpr const char* kStops[] = {
        "the", "and", "for", "was", "did", "why", "what", "that", "this", "with",
        "from", "into", "then", "than", "but", "not", "you", "are", "its", "it",
        "is", "of", "to", "in", "on", "a", "an", "do", "does", "how", "when",
    };
    for (const char* s : kStops) {
        if (w == s) return true;
    }
    return false;
}

std::vector<std::string> query_tokens(std::string_view utterance) {
    std::vector<std::string> out;
    for (const std::string& t : tokenize_lower(utterance)) {
        if (t.size() < 3 || is_stopword(t)) continue;
        if (std::find(out.begin(), out.end(), t) == out.end()) out.push_back(t);
    }
    return out;
}

/* ---------------------------------------------------------------------------
 * Reference resolution against the durable history
 * ------------------------------------------------------------------------- */

/* Does `utterance` carry a pronoun/ellipsis that needs a referent? */
bool needs_referent(std::string_view low) {
    static constexpr const char* kPronouns[] = {" it", " that", " this", " they", " them"};
    for (const char* p : kPronouns) {
        if (low.find(p) != std::string_view::npos) return true;
    }
    if (has_word(low, "why") || has_word(low, "again")) return true;
    return false;
}

struct Classified {
    ChatIntent  intent = ChatIntent::STATUS_OVERVIEW;
    std::string arg;
};

Classified classify_utterance(std::string_view low, std::string_view original) {
    Classified c;

    /* task <id> */
    if (has_word(low, "task") || has_word(low, "tasks")) {
        const size_t p = low.find("task");
        size_t q = p + 4;
        if (q < low.size() && low[q] == 's') ++q;
        while (q < low.size() && std::isspace(static_cast<unsigned char>(low[q]))) ++q;
        if (q < low.size()) {
            const size_t end = low.find(' ', q);
            c.intent = ChatIntent::TASK_LOOKUP;
            c.arg    = trim(original.substr(
                q, end == std::string_view::npos ? std::string_view::npos : end - q));
            return c;
        }
    }

    if (has_word(low, "propose") || has_word(low, "plan") || low.find("work on") != std::string_view::npos) {
        c.intent = ChatIntent::PROPOSE_WORK;
        c.arg    = trim(original);
        return c;
    }
    if (low.find("next experiment") != std::string_view::npos ||
        low.find("what next") != std::string_view::npos) {
        c.intent = ChatIntent::NEXT_EXPERIMENT;
        return c;
    }
    if (low.find("what changed") != std::string_view::npos ||
        low.find("changed since") != std::string_view::npos ||
        has_word(low, "changed")) {
        c.intent = ChatIntent::WHAT_CHANGED;
        return c;
    }
    if (has_word(low, "explain") && has_word(low, "failure")) {
        c.intent = ChatIntent::EXPLAIN_FAILURE;
        return c;
    }
    if (has_word(low, "fail") || has_word(low, "failed") || has_word(low, "failure")) {
        c.intent = (has_word(low, "why")) ? ChatIntent::EXPLAIN_FAILURE
                                          : ChatIntent::FAILURE_DIAGNOSTICS;
        return c;
    }
    if (has_word(low, "sealed") || has_word(low, "seal")) {
        c.intent = ChatIntent::SEALED_SUMMARY;
        return c;
    }
    if (has_word(low, "sabotage")) {
        c.intent = ChatIntent::SABOTAGE_BLOCKS;
        return c;
    }
    if (has_word(low, "phase") || has_word(low, "dag")) {
        c.intent = ChatIntent::PHASE_DAG_SUMMARY;
        return c;
    }
    if (has_word(low, "frontier") || has_word(low, "bar") || has_word(low, "bars")) {
        c.intent = ChatIntent::FRONTIER_BARS;
        return c;
    }
    if (has_word(low, "tail") || low.find("flight recorder") != std::string_view::npos) {
        c.intent = ChatIntent::FLIGHT_RECORDER_TAIL;
        return c;
    }
    if (has_word(low, "pause")) {
        c.intent = ChatIntent::CONTROL_PAUSE;
        return c;
    }
    if (has_word(low, "resume")) {
        c.intent = ChatIntent::CONTROL_RESUME;
        return c;
    }
    if (has_word(low, "sync")) {
        c.intent = ChatIntent::SYNC_MISSION;
        return c;
    }
    if (has_word(low, "native")) {
        c.intent = ChatIntent::NATIVE_SESSION_AUDIT;
        return c;
    }
    if (has_word(low, "axiom") || has_word(low, "axiomatic")) {
        c.intent = ChatIntent::AXIOMATIC_SUMMARY;
        return c;
    }
    if (has_word(low, "status") || has_word(low, "state")) {
        c.intent = ChatIntent::STATUS_OVERVIEW;
        return c;
    }
    c.intent = ChatIntent::STATUS_OVERVIEW;
    return c;
}

bool is_failure_kind(std::string_view kind) {
    return kind == "FAILURE" || kind == "PLASMA_QUENCH";
}

bool is_sealed_kind(std::string_view kind) {
    return kind == "CHECKPOINT_SEAL" || kind == "HNS_SEALED";
}

ConductorIntent make_control_intent(ChatIntent intent, std::string_view arg) {
    ConductorIntent ci;
    ci.kind = "dispatch";
    ci.requires_signed_approval = true;
    switch (intent) {
        case ChatIntent::CONTROL_PAUSE:
            ci.narrative = "pause daemon control";
            ci.slots["target"] = "daemon_state.control";
            ci.slots["action"] = "pause";
            break;
        case ChatIntent::CONTROL_RESUME:
            ci.narrative = "resume daemon control";
            ci.slots["target"] = "daemon_state.control";
            ci.slots["action"] = "resume";
            break;
        case ChatIntent::SYNC_MISSION:
            ci.narrative = "sync mission watermark";
            ci.slots["target"] = "mission_clauses.sync";
            ci.slots["action"] = "sync";
            ci.slots["watermark"] = std::string(arg);
            break;
        default:
            break;
    }
    return ci;
}

} // namespace

/* ============================================================================
 * ChatEventProjector
 * ============================================================================ */

const char* chat_intent_name(ChatIntent intent) noexcept {
    switch (intent) {
        case ChatIntent::STATUS_OVERVIEW:      return "status_overview";
        case ChatIntent::SEALED_SUMMARY:       return "sealed_summary";
        case ChatIntent::FAILURE_DIAGNOSTICS:  return "failure_diagnostics";
        case ChatIntent::SABOTAGE_BLOCKS:      return "sabotage_blocks";
        case ChatIntent::PHASE_DAG_SUMMARY:    return "phase_dag_summary";
        case ChatIntent::FRONTIER_BARS:        return "frontier_bars";
        case ChatIntent::FLIGHT_RECORDER_TAIL: return "flight_recorder_tail";
        case ChatIntent::CONTROL_PAUSE:        return "control_pause";
        case ChatIntent::CONTROL_RESUME:       return "control_resume";
        case ChatIntent::SYNC_MISSION:         return "sync_mission";
        case ChatIntent::NATIVE_SESSION_AUDIT: return "native_session_audit";
        case ChatIntent::AXIOMATIC_SUMMARY:    return "axiomatic_summary";
        case ChatIntent::TASK_LOOKUP:          return "task_lookup";
        case ChatIntent::EXPLAIN_FAILURE:      return "explain_failure";
        case ChatIntent::NEXT_EXPERIMENT:      return "next_experiment";
        case ChatIntent::WHAT_CHANGED:         return "what_changed";
        case ChatIntent::PROPOSE_WORK:         return "propose_work";
    }
    return "unknown";
}

void ChatEventProjector::ingest_event(const ChatEventRecord& ev) {
    events_.push_back(ev);
}

void ChatEventProjector::register_task(std::string_view task_id,
                                       std::string_view state,
                                       std::string_view receipt_sha256) {
    tasks_[std::string(task_id)] = TaskRecord{std::string(state), std::string(receipt_sha256)};
}

void ChatEventProjector::set_frontier_bar(std::string_view bar_name, double value, double target) {
    for (auto& b : bars_) {
        if (b.name == bar_name) {
            b.value = value;
            b.target = target;
            return;
        }
    }
    bars_.push_back(FrontierBar{std::string(bar_name), value, target});
}

void ChatEventProjector::set_phase_dag_summary(std::string_view dag_desc) {
    phase_dag_desc_ = std::string(dag_desc);
}

void ChatEventProjector::set_mission_watermark(std::string_view clause_sha256) {
    mission_watermark_ = std::string(clause_sha256);
}

ChatResponse ChatEventProjector::query_task(std::string_view task_id) const {
    const uint64_t t0 = cyber::core::now_ns();
    ChatResponse res;
    const auto it = tasks_.find(std::string(task_id));
    if (it == tasks_.end()) {
        res.grounded    = true;
        res.status_code = "NODATA:task-absent";
        res.body        = "NODATA:task-absent (" + std::string(task_id) + ")";
        res.latency_ms  = static_cast<double>(cyber::core::now_ns() - t0) / 1e6;
        return res;
    }
    res.grounded    = true;
    res.status_code = "OK";
    res.body        = "task=" + std::string(task_id) + " state=" + it->second.state;
    if (!it->second.receipt_sha256.empty()) {
        res.citations.push_back("receipt:" + it->second.receipt_sha256);
    }
    res.latency_ms = static_cast<double>(cyber::core::now_ns() - t0) / 1e6;
    return res;
}

ChatResponse ChatEventProjector::query_intent(ChatIntent intent, std::string_view arg) {
    const uint64_t t0 = cyber::core::now_ns();
    if (intent == ChatIntent::TASK_LOOKUP) {
        return query_task(arg);
    }

    ChatResponse res;
    res.grounded = true;
    res.status_code = "OK";
    std::ostringstream out;

    switch (intent) {
        case ChatIntent::STATUS_OVERVIEW: {
            out << "state=" << (paused_ ? "PAUSED" : "RUNNING")
                << " events=" << events_.size()
                << " tasks=" << tasks_.size()
                << " watermark=" << mission_watermark_;
            break;
        }
        case ChatIntent::SEALED_SUMMARY: {
            size_t sealed = 0;
            for (const auto& ev : events_) {
                if (ev.event_kind == "CHECKPOINT_SEAL" || ev.event_kind == "HNS_SEALED") {
                    ++sealed;
                    if (!ev.receipt_sha256.empty()) {
                        res.citations.push_back(ev.file_ref + "@" + ev.receipt_sha256);
                    }
                }
            }
            out << "sealed_count=" << sealed;
            break;
        }
        case ChatIntent::FAILURE_DIAGNOSTICS:
        case ChatIntent::EXPLAIN_FAILURE: {
            size_t failures = 0;
            for (const auto& ev : events_) {
                if (ev.event_kind == "FAILURE" || ev.event_kind == "PLASMA_QUENCH") {
                    ++failures;
                    out << "[" << ev.lamport_seq << "] " << ev.summary << "; ";
                    if (!ev.receipt_sha256.empty()) {
                        res.citations.push_back("receipt:" + ev.receipt_sha256);
                    }
                }
            }
            if (failures == 0) out << "failures=0";
            break;
        }
        case ChatIntent::SABOTAGE_BLOCKS: {
            size_t blocks = 0;
            for (const auto& ev : events_) {
                if (ev.event_kind == "SABOTAGE_BLOCK") {
                    ++blocks;
                    res.citations.push_back("receipt:" + ev.receipt_sha256);
                }
            }
            out << "sabotage_blocks=" << blocks;
            break;
        }
        case ChatIntent::PHASE_DAG_SUMMARY: {
            out << "phase_dag=" << phase_dag_desc_;
            break;
        }
        case ChatIntent::FRONTIER_BARS: {
            out << "bars=" << bars_.size();
            for (const auto& b : bars_) {
                out << " [" << b.name << "=" << b.value << "/" << b.target << "]";
            }
            break;
        }
        case ChatIntent::FLIGHT_RECORDER_TAIL: {
            const size_t start = events_.size() > 5 ? events_.size() - 5 : 0;
            out << "tail_count=" << (events_.size() - start);
            for (size_t i = start; i < events_.size(); ++i) {
                out << " #" << events_[i].lamport_seq << ":" << events_[i].event_kind;
                if (!events_[i].receipt_sha256.empty()) {
                    res.citations.push_back("receipt:" + events_[i].receipt_sha256);
                }
            }
            break;
        }
        case ChatIntent::CONTROL_PAUSE: {
            paused_ = true;
            out << "control=PAUSED";
            break;
        }
        case ChatIntent::CONTROL_RESUME: {
            paused_ = false;
            out << "control=RESUMED";
            break;
        }
        case ChatIntent::SYNC_MISSION: {
            if (!arg.empty()) {
                mission_watermark_ = std::string(arg);
            }
            out << "mission_synced watermark=" << mission_watermark_;
            break;
        }
        case ChatIntent::NATIVE_SESSION_AUDIT: {
            size_t hns_events = 0;
            for (const auto& ev : events_) {
                if (ev.event_kind == "HNS_SEALED") ++hns_events;
            }
            out << "native_hns_sessions=" << hns_events;
            break;
        }
        case ChatIntent::AXIOMATIC_SUMMARY: {
            size_t v49_issues = 0;
            for (const auto& ev : events_) {
                if (ev.event_kind == "AXIOM_VIOLATION") ++v49_issues;
            }
            out << "axiomatic_layers=8 v49_violations=" << v49_issues;
            break;
        }
        case ChatIntent::NEXT_EXPERIMENT: {
            size_t failures = 0;
            for (const auto& ev : events_) {
                if (ev.event_kind == "FAILURE" || ev.event_kind == "PLASMA_QUENCH") ++failures;
            }
            out << (failures > 0 ? "next_experiment=investigate_most_recent_failure"
                                : "NODATA:no-failure-context");
            break;
        }
        case ChatIntent::WHAT_CHANGED: {
            const size_t start = events_.size() > 3 ? events_.size() - 3 : 0;
            out << "changed_count=" << (events_.size() - start);
            for (size_t i = start; i < events_.size(); ++i) {
                out << " #" << events_[i].lamport_seq << ":" << events_[i].event_kind;
                if (!events_[i].receipt_sha256.empty()) {
                    res.citations.push_back("receipt:" + events_[i].receipt_sha256);
                }
            }
            break;
        }
        case ChatIntent::PROPOSE_WORK: {
            const Decomposition d = cyber::control::decompose_narrative(arg);
            out << "proposal_intents=" << d.intents.size();
            break;
        }
        case ChatIntent::TASK_LOOKUP:
            break;
    }

    res.body = out.str();
    res.latency_ms = static_cast<double>(cyber::core::now_ns() - t0) / 1e6;
    return res;
}

/* ============================================================================
 * SideChatSession
 * ============================================================================ */

struct SideChatSession::Impl {
    struct Bar {
        std::string name;
        double      value  = 0.0;
        double      target = 0.0;
    };

    std::string db_path;
    std::string conversation_id;
    std::string queue_path;
    std::string last_turn_id;

    std::unique_ptr<ConversationStore> store;

    std::vector<ChatEventRecord> events;
    std::unordered_map<std::string, std::pair<std::string, std::string>> tasks;
    std::unordered_map<std::string, std::string> kg_nodes;
    std::vector<Bar> bars;

    std::string phase_dag  = "P0->P1->P2->P3->P4->P5->P6";
    std::string watermark  = "0000000000000000";

    uint64_t    last_seen_seq = 0;
    std::string last_intent;
    std::string last_arg;

    SourceResolver build_resolver() const {
        SourceResolver r;
        for (const ChatEventRecord& ev : events) {
            const std::string label = "event#" + std::to_string(ev.lamport_seq) + " " + ev.event_kind;
            if (!ev.receipt_sha256.empty()) {
                r.add(Anchor{Anchor::Kind::ReceiptSha, ev.receipt_sha256}, label);
            }
            if (!ev.file_ref.empty()) {
                r.add(Anchor{Anchor::Kind::FileLine, ev.file_ref}, label);
            }
        }
        for (const auto& [id, rec] : tasks) {
            if (!rec.second.empty()) {
                r.add(Anchor{Anchor::Kind::ReceiptSha, rec.second}, "task " + id);
            }
        }
        for (const auto& [cid, label] : kg_nodes) {
            r.add(Anchor{Anchor::Kind::KgNode, cid}, label);
        }
        return r;
    }

    std::vector<Anchor> event_anchors(const ChatEventRecord& ev) const {
        std::vector<Anchor> out;
        if (!ev.receipt_sha256.empty()) out.push_back(Anchor{Anchor::Kind::ReceiptSha, ev.receipt_sha256});
        if (!ev.file_ref.empty()) out.push_back(Anchor{Anchor::Kind::FileLine, ev.file_ref});
        return out;
    }

    std::vector<ChatTurnView> history_views() const {
        std::vector<ChatTurnView> out;
        uint64_t seq = 0;
        for (const Turn& t : store->history(conversation_id)) {
            ChatTurnView v;
            v.seq          = ++seq;
            v.role         = cyber::control::role_name(t.role);
            v.text         = t.text;
            v.intent       = t.intent;
            v.render_class = cyber::control::render_class_name(t.render_class);
            for (const Anchor& a : t.anchors) v.anchors.push_back(anchor_to_string(a));
            out.push_back(std::move(v));
        }
        return out;
    }

    /* Persists a proposal and, when a queue is configured, appends it to the
     * JSONL queue. This never executes anything. */
    void persist_proposals(const std::vector<ConductorIntent>& intents) {
        for (const ConductorIntent& ci : intents) {
            store->append_conductor_intent(conversation_id, ci);
            if (!queue_path.empty()) {
                FileIntentSink sink(queue_path);
                sink.emit(ci);
            }
        }
    }
};

SideChatSession::SideChatSession(std::string db_path, std::string conductor_queue_path)
    : impl_(std::make_unique<Impl>()) {
    impl_->db_path    = std::move(db_path);
    impl_->queue_path = std::move(conductor_queue_path);
    impl_->store      = std::make_unique<ConversationStore>(impl_->db_path);

    const std::string sidecar = impl_->db_path + ".sidechat_conv";
    std::string id;
    {
        std::ifstream in(sidecar);
        std::getline(in, id);
    }
    if (!id.empty() && impl_->store->has_conversation(id)) {
        impl_->conversation_id = id;
    } else {
        impl_->conversation_id = impl_->store->create_conversation("side-chat");
        std::ofstream out(sidecar, std::ios::trunc);
        out << impl_->conversation_id << '\n';
    }

    const std::vector<Turn> history = impl_->store->history(impl_->conversation_id);
    if (!history.empty()) impl_->last_turn_id = history.back().id;
}

SideChatSession::~SideChatSession() = default;

void SideChatSession::ingest_event(const ChatEventRecord& ev) {
    impl_->events.push_back(ev);
}

void SideChatSession::register_task(std::string_view task_id,
                                    std::string_view state,
                                    std::string_view receipt_sha256) {
    impl_->tasks[std::string(task_id)] =
        {std::string(state), std::string(receipt_sha256)};
}

void SideChatSession::register_kg_node(std::string_view cid, std::string_view label) {
    impl_->kg_nodes[std::string(cid)] = std::string(label);
}

void SideChatSession::set_frontier_bar(std::string_view bar_name, double value, double target) {
    for (auto& b : impl_->bars) {
        if (b.name == bar_name) {
            b.value  = value;
            b.target = target;
            return;
        }
    }
    impl_->bars.push_back(Impl::Bar{std::string(bar_name), value, target});
}

void SideChatSession::set_phase_dag_summary(std::string_view dag_desc) {
    impl_->phase_dag = std::string(dag_desc);
}

void SideChatSession::set_mission_watermark(std::string_view clause_sha256) {
    impl_->watermark = std::string(clause_sha256);
}

const std::string& SideChatSession::conversation_id() const noexcept {
    return impl_->conversation_id;
}

std::size_t SideChatSession::turn_count() const {
    return impl_->store->history(impl_->conversation_id).size();
}

std::size_t SideChatSession::conductor_intent_count() const {
    return impl_->store->conductor_intents(impl_->conversation_id).size();
}

ChatResolution SideChatSession::resolve(std::string_view utterance) const {
    const std::string low = to_lower(utterance);
    const Classified  cls = classify_utterance(low, utterance);

    ChatResolution out;
    out.intent = cls.intent;
    out.arg    = cls.arg;

    /* Ellipsis: a bare "why?" repeats the previous intent and argument. An
     * explicit domain word ("why did it fail") is never overridden. */
    if (!impl_->last_intent.empty() && out.arg.empty() &&
        out.intent == ChatIntent::STATUS_OVERVIEW &&
        (has_word(low, "why") || has_word(low, "again"))) {
        for (uint32_t i = 0; i < static_cast<uint32_t>(ChatIntent::PROPOSE_WORK) + 1; ++i) {
            const auto candidate = static_cast<ChatIntent>(i);
            if (impl_->last_intent == chat_intent_name(candidate)) {
                out.intent = candidate;
                out.arg    = impl_->last_arg;
                break;
            }
        }
    }

    const bool wants_referent =
        (out.intent == ChatIntent::EXPLAIN_FAILURE || out.intent == ChatIntent::TASK_LOOKUP) &&
        out.arg.empty() && needs_referent(low);

    if (wants_referent) {
        const ReferentScan scan = scan_operator_referents(impl_->history_views());
        if (scan.ambiguous) {
            out.ambiguous      = true;
            out.candidates     = scan.candidates;
            out.default_choice = scan.candidates.front();
            out.question       = "which referent did you mean? candidates: [";
            for (size_t i = 0; i < scan.candidates.size(); ++i) {
                if (i != 0) out.question += ", ";
                out.question += scan.candidates[i];
            }
            out.question += "]; default: " + out.default_choice;
        } else if (!scan.candidates.empty()) {
            out.arg = scan.candidates.front();
        }
    }
    return out;
}

ChatContext SideChatSession::context_for(std::string_view utterance) const {
    ChatContext ctx;
    const std::vector<ChatTurnView> views = impl_->history_views();

    constexpr size_t kRecentWindow = 8;
    const size_t recent_start = views.size() > kRecentWindow ? views.size() - kRecentWindow : 0;
    for (size_t i = recent_start; i < views.size(); ++i) ctx.recent.push_back(views[i]);

    const std::vector<std::string> q = query_tokens(utterance);

    struct Scored {
        long long score = 0;
        uint64_t  seq   = 0;
        ChatTurnView view;
    };
    std::vector<Scored> scored;
    for (size_t i = 0; i < recent_start; ++i) {
        const ChatTurnView& v = views[i];
        long long score = 0;
        for (const std::string& t : q) {
            bool anchor_hit = false;
            for (const std::string& a : v.anchors) {
                if (a.find(t) != std::string::npos) anchor_hit = true;
            }
            if (anchor_hit || v.text.find(t) != std::string::npos) {
                score += 3;
            } else if (to_lower(v.text).find(t) != std::string::npos) {
                score += 1;
            }
        }
        if (score > 0) scored.push_back(Scored{score, v.seq, v});
    }

    std::sort(scored.begin(), scored.end(), [](const Scored& a, const Scored& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.seq > b.seq;
    });
    for (size_t i = 0; i < scored.size() && i < 3; ++i) {
        ctx.relevant.push_back(scored[i].view);
    }
    return ctx;
}

ChatResponse SideChatSession::query_intent(ChatIntent intent, std::string_view arg) {
    const uint64_t t0 = cyber::core::now_ns();
    const SourceResolver resolver = impl_->build_resolver();

    std::ostringstream raw;
    auto fact = [&](std::string text, const std::vector<Anchor>& anchors) {
        raw << sanitize_text(text);
        for (const Anchor& a : anchors) raw << anchor_marker(a);
        raw << ". ";
    };
    auto nodata = [&](std::string_view reason) {
        raw << "NODATA:" << reason << ". ";
    };

    /* Control intents are proposals, never in-memory executions. */
    if (intent == ChatIntent::CONTROL_PAUSE || intent == ChatIntent::CONTROL_RESUME ||
        intent == ChatIntent::SYNC_MISSION) {
        ChatResponse res;
        res.grounded    = true;
        res.status_code = "PROPOSED";
        res.body        = cyber::control::render_conductor_proposal(
            make_control_intent(intent, arg));
        res.latency_ms = static_cast<double>(cyber::core::now_ns() - t0) / 1e6;
        return res;
    }

    switch (intent) {
        case ChatIntent::STATUS_OVERVIEW: {
            bool any = false;
            if (!impl_->events.empty()) {
                const ChatEventRecord& ev = impl_->events.back();
                const auto a = impl_->event_anchors(ev);
                if (a.empty()) {
                    nodata("event-unanchored");
                } else {
                    fact("event_count=" + std::to_string(impl_->events.size()), a);
                    any = true;
                }
            }
            if (!impl_->tasks.empty()) {
                bool emitted = false;
                for (const auto& [id, rec] : impl_->tasks) {
                    if (rec.second.empty()) continue;
                    fact("task_count=" + std::to_string(impl_->tasks.size()),
                         {Anchor{Anchor::Kind::ReceiptSha, rec.second}});
                    emitted = true;
                    any     = true;
                    break;
                }
                if (!emitted) nodata("task-receipt-absent");
            }
            if (is_hex64(impl_->watermark) && impl_->watermark != std::string(16, '0')) {
                fact("mission_watermark=" + impl_->watermark,
                     {Anchor{Anchor::Kind::ReceiptSha, impl_->watermark}});
                any = true;
            }
            if (!any) nodata("no-projections");
            break;
        }
        case ChatIntent::SEALED_SUMMARY: {
            size_t sealed = 0;
            for (const ChatEventRecord& ev : impl_->events) {
                if (!is_sealed_kind(ev.event_kind)) continue;
                ++sealed;
                const auto a = impl_->event_anchors(ev);
                if (a.empty()) {
                    nodata("sealed-event-unanchored");
                } else {
                    fact("sealed " + ev.event_kind + " #" + std::to_string(ev.lamport_seq), a);
                }
            }
            if (sealed == 0) nodata("no-sealed-events");
            break;
        }
        case ChatIntent::FAILURE_DIAGNOSTICS:
        case ChatIntent::EXPLAIN_FAILURE: {
            const std::string filter(arg);
            if (!filter.empty() && impl_->tasks.find(filter) == impl_->tasks.end()) {
                nodata("task-absent");
                break;
            }
            size_t failures = 0;
            for (const ChatEventRecord& ev : impl_->events) {
                if (!is_failure_kind(ev.event_kind)) continue;
                if (!filter.empty() && ev.task_id != filter) continue;
                ++failures;
                const auto a = impl_->event_anchors(ev);
                if (a.empty()) {
                    nodata("failure-event-unanchored");
                    continue;
                }
                std::string text = "failure #" + std::to_string(ev.lamport_seq);
                if (!ev.task_id.empty()) text += " task " + ev.task_id;
                if (!ev.summary.empty()) text += " " + ev.summary;
                fact(text, a);
            }
            if (failures == 0) {
                nodata(filter.empty() ? "no-failures" : "no-failures-for-task");
            }
            if (!filter.empty()) {
                const auto it = impl_->tasks.find(filter);
                if (it != impl_->tasks.end()) {
                    if (it->second.second.empty()) {
                        nodata("task-receipt-absent");
                    } else {
                        fact("task " + filter + " state " + it->second.first,
                             {Anchor{Anchor::Kind::ReceiptSha, it->second.second}});
                    }
                }
            }
            break;
        }
        case ChatIntent::SABOTAGE_BLOCKS: {
            size_t blocks = 0;
            for (const ChatEventRecord& ev : impl_->events) {
                if (ev.event_kind != "SABOTAGE_BLOCK") continue;
                ++blocks;
                const auto a = impl_->event_anchors(ev);
                if (a.empty()) {
                    nodata("sabotage-event-unanchored");
                } else {
                    fact("sabotage_block #" + std::to_string(ev.lamport_seq), a);
                }
            }
            if (blocks == 0) nodata("no-sabotage-blocks");
            break;
        }
        case ChatIntent::PHASE_DAG_SUMMARY:
            nodata("phase-dag-unanchored");
            break;
        case ChatIntent::FRONTIER_BARS:
            nodata("frontier-bars-unreceipted");
            break;
        case ChatIntent::FLIGHT_RECORDER_TAIL: {
            const size_t start = impl_->events.size() > 5 ? impl_->events.size() - 5 : 0;
            if (impl_->events.empty()) {
                nodata("no-events");
                break;
            }
            for (size_t i = start; i < impl_->events.size(); ++i) {
                const ChatEventRecord& ev = impl_->events[i];
                const auto a = impl_->event_anchors(ev);
                if (a.empty()) {
                    nodata("event-unanchored");
                } else {
                    fact("tail #" + std::to_string(ev.lamport_seq) + " " + ev.event_kind, a);
                }
            }
            break;
        }
        case ChatIntent::NATIVE_SESSION_AUDIT: {
            size_t hns = 0;
            for (const ChatEventRecord& ev : impl_->events) {
                if (ev.event_kind != "HNS_SEALED") continue;
                ++hns;
                const auto a = impl_->event_anchors(ev);
                if (a.empty()) {
                    nodata("hns-event-unanchored");
                } else {
                    fact("native_hns_session #" + std::to_string(ev.lamport_seq), a);
                }
            }
            if (hns == 0) nodata("no-native-sessions");
            break;
        }
        case ChatIntent::AXIOMATIC_SUMMARY: {
            size_t violations = 0;
            for (const ChatEventRecord& ev : impl_->events) {
                if (ev.event_kind != "AXIOM_VIOLATION") continue;
                ++violations;
                const auto a = impl_->event_anchors(ev);
                if (a.empty()) {
                    nodata("axiom-event-unanchored");
                } else {
                    fact("axiom_violation #" + std::to_string(ev.lamport_seq), a);
                }
            }
            if (violations == 0) nodata("no-axiom-violations");
            break;
        }
        case ChatIntent::TASK_LOOKUP: {
            const auto it = impl_->tasks.find(std::string(arg));
            if (it == impl_->tasks.end()) {
                nodata("task-absent");
            } else if (it->second.second.empty()) {
                nodata("task-receipt-absent");
            } else {
                fact("task " + std::string(arg) + " state " + it->second.first,
                     {Anchor{Anchor::Kind::ReceiptSha, it->second.second}});
            }
            break;
        }
        case ChatIntent::WHAT_CHANGED: {
            size_t changed = 0;
            for (const ChatEventRecord& ev : impl_->events) {
                if (ev.lamport_seq <= impl_->last_seen_seq) continue;
                ++changed;
                const auto a = impl_->event_anchors(ev);
                if (a.empty()) {
                    nodata("event-unanchored");
                } else {
                    fact("changed #" + std::to_string(ev.lamport_seq) + " " + ev.event_kind, a);
                }
            }
            if (changed == 0) nodata("no-change");
            break;
        }
        case ChatIntent::NEXT_EXPERIMENT: {
            const ChatEventRecord* last = nullptr;
            for (const ChatEventRecord& ev : impl_->events) {
                if (is_failure_kind(ev.event_kind)) last = &ev;
            }
            if (last == nullptr) {
                nodata("no-failure-context");
                break;
            }
            const auto a = impl_->event_anchors(*last);
            if (a.empty()) {
                nodata("failure-event-unanchored");
                break;
            }
            std::string summary = last->summary.empty() ? "failure" : last->summary;
            fact("next_experiment_from failure #" + std::to_string(last->lamport_seq) +
                     " " + summary,
                 a);
            const Decomposition d =
                cyber::control::decompose_narrative("investigate " + summary);
            if (!d.intents.empty()) {
                RenderedGrounding g = render_grounded(raw.str(), resolver);
                ChatResponse res;
                res.grounded    = true;
                res.status_code = "PROPOSED";
                res.body        = g.body + "\n" +
                                  cyber::control::render_conductor_proposal(d.intents.front()) + "\n";
                res.citations = g.citations;
                res.latency_ms = static_cast<double>(cyber::core::now_ns() - t0) / 1e6;
                return res;
            }
            break;
        }
        case ChatIntent::PROPOSE_WORK: {
            if (trim(arg).empty()) {
                nodata("narrative-absent");
                break;
            }
            const Decomposition d = cyber::control::decompose_narrative(std::string(arg));
            if (d.intents.empty()) {
                nodata("no-intent");
                break;
            }
            std::ostringstream cards;
            for (const ConductorIntent& ci : d.intents) {
                cards << cyber::control::render_conductor_proposal(ci) << '\n';
            }
            ChatResponse res;
            res.grounded    = true;
            res.status_code = "PROPOSED";
            res.body        = cards.str();
            res.latency_ms  = static_cast<double>(cyber::core::now_ns() - t0) / 1e6;
            return res;
        }
        case ChatIntent::CONTROL_PAUSE:
        case ChatIntent::CONTROL_RESUME:
        case ChatIntent::SYNC_MISSION:
            break;
    }

    const RenderedGrounding g = render_grounded(raw.str(), resolver);
    ChatResponse res;
    res.grounded    = true;
    res.status_code = g.status_code;
    res.body        = g.body;
    res.citations   = g.citations;
    res.latency_ms  = static_cast<double>(cyber::core::now_ns() - t0) / 1e6;
    return res;
}

ChatResponse SideChatSession::propose_work(std::string_view narrative) {
    const uint64_t t0 = cyber::core::now_ns();
    ChatResponse res;
    res.grounded = true;
    const std::string text = trim(narrative);
    if (text.empty()) {
        res.status_code = "NODATA:narrative-absent";
        res.body        = "NODATA:narrative-absent\n";
        res.latency_ms  = static_cast<double>(cyber::core::now_ns() - t0) / 1e6;
        return res;
    }

    const Decomposition d = cyber::control::decompose_narrative(text);
    if (d.intents.empty()) {
        res.status_code = "NODATA:no-intent";
        res.body        = "NODATA:no-intent\n";
        res.latency_ms  = static_cast<double>(cyber::core::now_ns() - t0) / 1e6;
        return res;
    }

    impl_->persist_proposals(d.intents);

    std::ostringstream body;
    for (const ConductorIntent& ci : d.intents) {
        body << cyber::control::render_conductor_proposal(ci) << '\n';
    }
    if (!impl_->queue_path.empty()) {
        body << "queue " << impl_->queue_path << " ("
             << impl_->store->conductor_intents(impl_->conversation_id).size()
             << " proposal(s) persisted; none executed)\n";
    }
    res.status_code = "PROPOSED";
    res.body        = body.str();
    res.latency_ms  = static_cast<double>(cyber::core::now_ns() - t0) / 1e6;
    return res;
}

ChatResponse SideChatSession::ask(std::string_view utterance) {
    const ChatResolution resolved = resolve(utterance);

    ChatResponse resp;
    if (resolved.ambiguous) {
        resp.grounded    = true;
        resp.status_code = "AMBIGUOUS:referent";
        resp.body        = "AMBIGUOUS:referent candidates=[";
        for (size_t i = 0; i < resolved.candidates.size(); ++i) {
            if (i != 0) resp.body += ", ";
            resp.body += resolved.candidates[i];
        }
        resp.body += "] default=" + resolved.default_choice + " question=" + resolved.question;
    } else if (resolved.intent == ChatIntent::PROPOSE_WORK) {
        resp = propose_work(resolved.arg.empty() ? utterance : resolved.arg);
    } else if (resolved.intent == ChatIntent::CONTROL_PAUSE ||
               resolved.intent == ChatIntent::CONTROL_RESUME ||
               resolved.intent == ChatIntent::SYNC_MISSION) {
        const ConductorIntent ci = make_control_intent(resolved.intent, resolved.arg);
        impl_->persist_proposals({ci});
        resp.grounded    = true;
        resp.status_code = "PROPOSED";
        resp.body        = cyber::control::render_conductor_proposal(ci) + "\n";
    } else {
        resp = query_intent(resolved.intent, resolved.arg);
    }

    /* Persist the operator turn and the controller turn. */
    std::vector<Anchor> anchors;
    for (const std::string& s : resp.citations) {
        if (auto a = parse_anchor_string(s)) anchors.push_back(*a);
    }

    RenderClass rc = RenderClass::NoData;
    if (resp.status_code == "PROPOSED" || resp.status_code == "AMBIGUOUS:referent") {
        rc = RenderClass::Hypothesis;
    } else if (resp.status_code == "OK") {
        rc = RenderClass::Fact;
    }

    const Turn op = impl_->store->append_turn(
        impl_->conversation_id, impl_->last_turn_id, Role::Operator, utterance,
        chat_intent_name(resolved.intent), {}, RenderClass::NoData);
    const Turn ctrl = impl_->store->append_turn(
        impl_->conversation_id, op.id, Role::Controller, resp.body,
        chat_intent_name(resolved.intent), anchors, rc);
    impl_->last_turn_id = ctrl.id;

    impl_->last_intent = chat_intent_name(resolved.intent);
    impl_->last_arg    = resolved.arg;
    if (resolved.intent == ChatIntent::WHAT_CHANGED) {
        for (const ChatEventRecord& ev : impl_->events) {
            impl_->last_seen_seq = std::max(impl_->last_seen_seq, ev.lamport_seq);
        }
    }
    return resp;
}

/* ============================================================================
 * Read-only control-ledger ingestion for grounded CLI side-chat
 * ============================================================================ */

namespace {

struct SideChatStmt final {
    sqlite3_stmt* s = nullptr;
    explicit SideChatStmt(sqlite3_stmt* stmt) : s(stmt) {}
    ~SideChatStmt() {
        if (s != nullptr) cyber::sqlite::Api::get().finalize(s);
    }
    SideChatStmt(const SideChatStmt&)            = delete;
    SideChatStmt& operator=(const SideChatStmt&) = delete;
};

std::string sidechat_column_text(sqlite3_stmt* stmt, int column) {
    const cyber::sqlite::Api& api = cyber::sqlite::Api::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (txt == nullptr) return {};
    const int len = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt),
                       static_cast<std::size_t>(len < 0 ? 0 : len));
}

bool sidechat_has_table(sqlite3* db, const char* name) {
    const cyber::sqlite::Api& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(db,
                       "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name=?",
                       -1, &stmt, nullptr) != SQLITE_OK) {
        if (stmt != nullptr) api.finalize(stmt);
        return false;
    }
    SideChatStmt guard{stmt};
    api.bind_text(stmt, 1, name, -1, CYBER_SQLITE_TRANSIENT);
    return api.step(stmt) == SQLITE_ROW;
}

} // namespace

SideChatIngestReport ingest_control_db_ro(SideChatSession& session,
                                          const std::string& control_db_path) {
    SideChatIngestReport report;
    if (control_db_path.empty()) {
        report.status = "NODATA:control-db-absent";
        return report;
    }
    std::error_code ec;
    if (!std::filesystem::exists(control_db_path, ec) || ec) {
        report.status = "NODATA:control-db-absent";
        return report;
    }

    const cyber::sqlite::Api& api = cyber::sqlite::Api::get();
    sqlite3* db = nullptr;
    const int rc = api.open_v2(control_db_path.c_str(), &db,
                               SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, nullptr);
    if (rc != SQLITE_OK || db == nullptr) {
        if (db != nullptr) api.close_v2(db);
        report.status = "NODATA:control-db-open-failed";
        return report;
    }
    api.busy_timeout(db, 2000);

    const bool has_tasks  = sidechat_has_table(db, "tasks");
    const bool has_events = sidechat_has_table(db, "events");

    if (has_tasks) {
        sqlite3_stmt* stmt = nullptr;
        const int trc = api.prepare_v2(
            db,
            "SELECT task_id, status, COALESCE(result_sha256,'') FROM tasks "
            "ORDER BY updated_ns DESC LIMIT 256",
            -1, &stmt, nullptr);
        if (trc == SQLITE_OK) {
            SideChatStmt guard{stmt};
            while (api.step(stmt) == SQLITE_ROW) {
                const std::string id = sidechat_column_text(stmt, 0);
                if (id.empty()) continue;
                session.register_task(id, sidechat_column_text(stmt, 1),
                                      sidechat_column_text(stmt, 2));
                ++report.tasks;
            }
        } else {
            if (stmt != nullptr) api.finalize(stmt);
            stmt = nullptr;
            if (api.prepare_v2(db,
                               "SELECT task_id, status, '' FROM tasks "
                               "ORDER BY task_id LIMIT 256",
                               -1, &stmt, nullptr) == SQLITE_OK) {
                SideChatStmt guard{stmt};
                while (api.step(stmt) == SQLITE_ROW) {
                    const std::string id = sidechat_column_text(stmt, 0);
                    if (id.empty()) continue;
                    session.register_task(id, sidechat_column_text(stmt, 1), "");
                    ++report.tasks;
                }
            } else if (stmt != nullptr) {
                api.finalize(stmt);
            }
        }
    }

    if (has_events) {
        sqlite3_stmt* stmt = nullptr;
        const int erc = api.prepare_v2(
            db,
            "SELECT lamport_seq, event_kind, event_sha256, payload_json FROM events "
            "ORDER BY lamport_seq ASC LIMIT 512",
            -1, &stmt, nullptr);
        if (erc == SQLITE_OK) {
            SideChatStmt guard{stmt};
            while (api.step(stmt) == SQLITE_ROW) {
                const int64_t seq = api.column_int64(stmt, 0);
                ChatEventRecord ev;
                ev.lamport_seq    = static_cast<uint64_t>(seq < 0 ? 0 : seq);
                ev.event_kind     = sidechat_column_text(stmt, 1);
                ev.receipt_sha256 = sidechat_column_text(stmt, 2);
                ev.summary        = sidechat_column_text(stmt, 3);
                if (ev.summary.size() > 240) ev.summary.resize(240);
                if (ev.event_kind.empty()) continue;
                session.ingest_event(ev);
                ++report.events;
            }
        } else {
            if (stmt != nullptr) api.finalize(stmt);
            stmt = nullptr;
            if (api.prepare_v2(db,
                               "SELECT 0, event_kind, '', '' FROM events "
                               "ORDER BY event_kind LIMIT 256",
                               -1, &stmt, nullptr) == SQLITE_OK) {
                SideChatStmt guard{stmt};
                while (api.step(stmt) == SQLITE_ROW) {
                    ChatEventRecord ev;
                    ev.event_kind = sidechat_column_text(stmt, 1);
                    if (ev.event_kind.empty()) continue;
                    session.ingest_event(ev);
                    ++report.events;
                }
            } else if (stmt != nullptr) {
                api.finalize(stmt);
            }
        }
    }

    api.close_v2(db);

    if (!has_tasks && !has_events) {
        report.status = "NODATA:control-schema-absent";
    } else if (report.tasks == 0 && report.events == 0) {
        report.status = "NODATA:no-observation-rows";
    } else {
        report.status = "OK";
    }
    return report;
}

} // namespace cyber::upgrade
