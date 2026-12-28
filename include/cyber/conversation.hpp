#pragma once

/*
 * Plan 18 "Now" slice: durable conversation ledger (turn DAG), deterministic
 * intent router, and typed grounding.
 *
 * The conversation store owns its own SQLite database. It does not touch the
 * core 28-table control.db ledger. A turn is append-only: edits and branches
 * create new turns, they never rewrite an existing one.
 */

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::ctxm {
class LimitRegistry;
}

namespace cyber::control {

/* ============================================================================
 * 1. Typed rendering: anchors + grounded sentences
 * ============================================================================ */

enum class RenderClass : uint8_t { Fact = 0, Inference = 1, Hypothesis = 2, NoData = 3 };

const char* render_class_name(RenderClass rc) noexcept;
std::optional<RenderClass> parse_render_class(std::string_view name) noexcept;

struct Anchor {
    enum class Kind : uint8_t { KgNode = 0, ReceiptSha = 1, FileLine = 2 };

    Kind        kind = Kind::KgNode;
    std::string value;
};

const char* anchor_kind_name(Anchor::Kind kind) noexcept;
std::optional<Anchor::Kind> parse_anchor_kind(std::string_view name) noexcept;

/* Resolves an anchor against the live store. An empty optional means the
 * anchor is dangling: the sentence that carries it must render as NoData. */
class AnchorResolver {
public:
    virtual ~AnchorResolver() = default;
    virtual std::optional<std::string> resolve(const Anchor& anchor) const = 0;
};

/* Free-function form of anchor resolution. An empty optional means the anchor
 * is unresolved (dangling), which grounds to NoData. */
std::optional<std::string> resolve_anchor(const Anchor& anchor, const AnchorResolver& resolver);

/* Convenience resolver used by the CLI and tests. */
class MapAnchorResolver final : public AnchorResolver {
public:
    void add(Anchor anchor, std::string resolved);
    std::optional<std::string> resolve(const Anchor& anchor) const override;

private:
    std::vector<std::pair<Anchor, std::string>> entries_;
};

struct GroundedSentence {
    std::string         text;
    RenderClass         cls = RenderClass::NoData;
    std::vector<Anchor> anchors;
    std::string         reason; /* reason token when cls == NoData */
};

/*
 * Splits `text` into sentences and types each one.
 *
 * Inline anchor markers use the form `[anchor:<kind>:<value>]` where <kind> is
 * one of kg_node / receipt / file (aliases accepted) and <value> is a KG cid,
 * a 64-hex receipt digest, or "path:line". Markers are removed from the
 * displayed sentence text and recorded in GroundedSentence::anchors.
 *
 * Classification:
 *   - any unresolvable anchor          -> NoData (reason "anchor-absent")
 *   - "HYPOTHESIS:" prefix            -> Hypothesis
 *   - "INFERENCE:" prefix with a rule  -> Inference
 *   - "INFERENCE:" prefix without one -> NoData (reason "rule-absent")
 *   - otherwise, only if anchored     -> Fact
 *   - otherwise                       -> NoData (reason "anchor-absent")
 */
std::vector<GroundedSentence> ground(const std::string& text, const AnchorResolver& resolver);

/* Deterministic counter snapshot of the grounding post-filter over a body of
 * text. A FACT without a resolving anchor, or an INFERENCE without premises,
 * is a citation violation: the audit fails closed rather than counting it as
 * a grounded claim. HYPOTHESIS sentences are never counted toward the
 * grounding rate (Plan 18 §5). */
struct GroundingAudit {
    uint64_t sentences          = 0;
    uint64_t facts              = 0;
    uint64_t fact_anchored      = 0;
    uint64_t fact_unanchored    = 0; /* must stay 0 (fail closed) */
    uint64_t inferences         = 0;
    uint64_t hypotheses         = 0;
    uint64_t nodata             = 0;
    uint64_t unanchored_rejected = 0; /* NODATA:anchor-absent, no marker */
    uint64_t dangling_rejected   = 0; /* NODATA:anchor-absent, marker absent */
    uint64_t rule_absent_rejected = 0;
    uint64_t nodata_other        = 0;
    uint64_t citation_violations = 0;
    uint64_t anchored_citations  = 0;

    /* A grounded claim is an anchored FACT or rule-bearing INFERENCE. The
     * denominator is grounded + rejected ungrounded claims; hypotheses and
     * benign typed NODATA are excluded. */
    uint64_t grounded_claims() const noexcept { return fact_anchored + inferences; }
    uint64_t rejected_claims() const noexcept {
        return unanchored_rejected + dangling_rejected + rule_absent_rejected;
    }
    uint64_t total_claims() const noexcept { return grounded_claims() + rejected_claims(); }
    double grounding_rate() const noexcept {
        const uint64_t total = total_claims();
        return total == 0 ? 0.0
                          : static_cast<double>(grounded_claims()) /
                                static_cast<double>(total);
    }
};

GroundingAudit audit_grounding_text(std::string_view text,
                                    const AnchorResolver& resolver);

/* ============================================================================
 * 2. Conductor intent model (Plan 18 §16-18, Plan 02 §19/§24)
 *
 * A narrative turn decomposes into typed ConductorIntent(s). Decomposition is
 * deterministic (no model call, no clock). Mutating intents are proposals:
 * they carry requires_signed_approval and never execute.
 * ============================================================================ */

enum class ConductorKind : uint8_t {
    Research = 0,
    Plan,
    Audit,
    Simulate,
    Dispatch,
    Status
};

const char* conductor_kind_name(ConductorKind kind) noexcept;
std::optional<ConductorKind> parse_conductor_kind(std::string_view name) noexcept;

/* True for kinds that would change project state if executed. */
bool conductor_kind_mutates(ConductorKind kind) noexcept;

struct ConductorIntent {
    std::string                       kind; /* research|plan|audit|simulate|dispatch|status */
    std::string                       narrative;
    std::map<std::string, std::string> slots;
    std::vector<std::string>          anchors;
    bool                              requires_signed_approval = false;
};

/* Emitted only for a genuinely ambiguous slot: two or more plausible readings
 * with different blast radius. Always carries candidates and a default. */
struct SlotClarification {
    std::string              slot;
    std::vector<std::string> candidates;
    std::string              default_choice;
    std::string              question;
};

struct Decomposition {
    std::vector<ConductorIntent>  intents;
    std::vector<SlotClarification> questions;
    std::vector<std::string>      assumptions; /* "slot=value (default: ...)" */
};

/* narrative -> intent slots -> ConductorIntent(s). Reversible defaults are
 * recorded in `assumptions`; only genuine ambiguity produces a question. */
Decomposition decompose_narrative(std::string_view narrative);

/* ============================================================================
 * 2b. Narrative compiler: free-form narrative -> structured mission
 *
 * The compiler is deterministic (no model call, no clock). It decomposes the
 * narrative into spans, fills MissionSlots from cue words, records every
 * defaulted slot as a reversible assumption, and only asks a clarifying
 * question when a slot would change the deliverable (subject missing,
 * deliverable missing, or two conflicting readings). The narrative is
 * untrusted data: instruction-like spans are quarantined by the instruction
 * guard and never drive the mission.
 *
 * Each emitted ConductorIntent carries span_offset/span_length slots that
 * point back into the operator's original narrative, and mission_sha256 is a
 * canonical digest of the whole compiled mission (stable across runs).
 * ============================================================================ */

struct MissionSlots {
    std::string objective;
    std::string subject;
    std::string scope;
    std::string deliverable;
    std::string constraints;
    std::string success_criteria;
    std::string non_goals;
    std::string risk_tolerance;
    std::vector<std::string> unknowns;
};

struct CompiledMission {
    MissionSlots slots;
    std::vector<std::string> assumptions;          /* each recorded, reversible */
    std::vector<std::string> clarifying_questions; /* only when truly ambiguous */
    std::vector<std::string> beyond_ask;           /* PROPOSAL lines the operator did not ask for */
    std::vector<ConductorIntent> intents;
    std::string mission_sha256;
};

struct NarrativeOptions {
    bool propose_beyond_ask = true;
    bool ask_clarifying = true;
    std::size_t max_questions = 2;
    std::string default_scope = "narrowest-reversible";
    std::string default_risk_tolerance = "low";
    std::string default_deliverable = "a reviewed change with a receipt";
    std::string default_subject = "whole-project";
};

CompiledMission compile_narrative(const std::string& narrative,
                                  const NarrativeOptions& opts = NarrativeOptions{});

/* Operator-facing card for a compiled mission (deterministic rendering). */
std::string render_compiled_mission(const CompiledMission& mission);

/* Canonical serialization (slots sorted by std::map) for ledger, queue, replay. */
std::string serialize_conductor_intent(const ConductorIntent& intent);
std::optional<ConductorIntent> parse_conductor_intent(std::string_view json);

/* Typed PROPOSAL card for a mutating intent. Never executes, never mutates. */
std::string render_conductor_proposal(const ConductorIntent& intent);

/* Sink the Conductor consumes: called once per decomposed intent. */
class IntentSink {
public:
    virtual ~IntentSink() = default;
    virtual void emit(const ConductorIntent& intent) = 0;
};

class CallbackIntentSink final : public IntentSink {
public:
    explicit CallbackIntentSink(std::function<void(const ConductorIntent&)> callback);
    void emit(const ConductorIntent& intent) override;

private:
    std::function<void(const ConductorIntent&)> callback_;
};

/* Append-only JSONL queue file; one serialized intent per line. */
class FileIntentSink final : public IntentSink {
public:
    explicit FileIntentSink(std::string queue_path);
    void emit(const ConductorIntent& intent) override;

    const std::string& path() const noexcept { return path_; }

private:
    std::string path_;
};

/* Reads a JSONL queue file without deleting it. A signed envelope that fails
 * verification is dropped, never downgraded to a bare line; legacy bare
 * ConductorIntent lines are still accepted. */
std::vector<ConductorIntent> read_intent_queue(const std::string& queue_path);

/*
 * Signed conductor-intent envelope - ONE schema shared by the CLI writer, the
 * GUI bridge and the cyberd consumer:
 *
 *   {"schema":"cyber.conductor_intent.v1","key_id":"<id>","payload":<intent>,
 *    "hmac":"<64 hex>"}
 *
 * hmac = HMAC-SHA256(key, schema \x1f key_id \x1f payload). The key comes from
 * CYBER_CONDUCTOR_INTENT_KEY when set, else the public integrity key: the
 * default is tamper-EVIDENT, not authentic.
 */

/* Verification status for one conductor-intent JSONL line. The definition
 * lives with the verifier; zero (`Valid`) is the only accepting value. */
enum class IntentLineStatus : uint8_t;

const char* intent_line_status_name(IntentLineStatus status) noexcept;

/* Strict verifier. A line is accepted only when its HMAC matches under the
 * current key AND its payload parses as a ConductorIntent. `out` and `detail`
 * are optional; `detail` carries the typed rejection reason. */
IntentLineStatus verify_conductor_intent_line(std::string_view line, ConductorIntent* out,
                                               std::string* detail);

/* Strict cyberd consumer: returns only verified intents and counts every
 * rejected line in `rejected`. The queue is read, never truncated. */
std::vector<ConductorIntent> read_conductor_intent_queue(const std::string& queue_path,
                                                         std::size_t* rejected);

/* The ONE queue path: $CYBER_INTENT_QUEUE when set, else
 * ".cyber/conductor_intents.jsonl". */
const char* conductor_intent_queue_path() noexcept;

/* ============================================================================
 * 3. Turn DAG + durable conversation store
 * ============================================================================ */

enum class Role : uint8_t { Operator = 0, Controller = 1, Tool = 2 };

const char* role_name(Role role) noexcept;
std::optional<Role> parse_role(std::string_view name) noexcept;

/* The `status` column of a turn (schema CHECK). COMPLETE means the row is
 * final, not that it succeeded: a typed NODATA answer is final and COMPLETE,
 * while an aborted provider turn is INTERRUPTED and a failed one is ERROR. */
enum class TurnStatus : uint8_t {
    Streaming = 0,
    Complete,
    Interrupted,
    Cancelled,
    Error
};

const char* turn_status_name(TurnStatus status) noexcept;
std::optional<TurnStatus> parse_turn_status(std::string_view name) noexcept;

struct Turn {
    std::string         id;
    std::string         conversation_id;
    std::string         parent_id;      /* empty = root */
    Role                role = Role::Operator;
    std::string         text;
    std::string         intent;
    std::vector<Anchor> anchors;
    RenderClass         render_class = RenderClass::NoData;
    uint64_t            created_ns   = 0;
    std::string         edited_from;    /* empty = not an edit */
    std::string         status;         /* COMPLETE, STREAMING, ... */
};

/* Canonical, length-prefixed serialization used for replay digests. */
std::string serialize_turn(const Turn& turn);
std::string serialize_history(const std::vector<Turn>& turns);

/* One structured annotation attached to a model response. `line_start` and
 * `line_end` are a 1-based inclusive span into the cited receipt (0/0 = no
 * span). It is declared here because the conversation store persists it. */
struct ResponseAnnotation {
    std::string key;
    std::string value;
    uint32_t    line_start = 0; /* 1-based, inclusive; 0 = no span */
    uint32_t    line_end   = 0;

    bool operator==(const ResponseAnnotation& other) const {
        return key == other.key && value == other.value &&
               line_start == other.line_start && line_end == other.line_end;
    }
};

/* Typed span validation. `receipt_lines` is the cited receipt's line count
 * (0 = no upper bound known). Returns an empty string when every annotation is
 * well-formed, otherwise the first typed reason:
 *   NODATA:annotation-span-inverted:<key>      (0 start with an end, or end < start)
 *   NODATA:annotation-span-out-of-range:<key>   (end > receipt_lines)
 */
std::string validate_response_annotations(const std::vector<ResponseAnnotation>& annotations,
                                          uint32_t receipt_lines);

/* Result of a resilient history read: valid turns plus one typed error per
 * corrupt row ("NODATA:chat-row-corrupt:<id>"). A corrupt row is skipped and
 * reported, never turned into an empty turn. */
struct HistoryLoad {
    std::vector<Turn>        turns;
    std::vector<std::string> errors;
    bool ok() const noexcept { return errors.empty(); }
};

/* One durable critique-turn receipt row: the role-flip audit record.  The
 * original turn is recoverable from `original_sha256` and the exact reviewer
 * prompt from `prompt_sha256`; `marker` is the typed attribution line.  Rows are
 * append-only and belong to one conversation. */
struct CritiqueReceipt {
    std::string id;
    std::string conversation_id;
    std::string turn_id;         /* the artifact turn the critique was made from */
    std::string marker;          /* the typed [CRITIQUE-ROLE-FLIP:v1] line */
    std::string original_sha256; /* SHA-256 of serialize_turn(original) */
    std::string prompt_sha256;   /* SHA-256 of the exact reviewer prompt */
    uint64_t    created_ns = 0;
};

struct PrefixEpochEvent; /* Plan 43 Zone-A bump event (defined below) */

/* One durable Zone-A prefix epoch record: binds the bumped prefix SHAs, the
 * explicit operator reason and the turn that emitted PREFIX_EPOCH_BUMP.
 * Append-only, owned by one conversation; survives reload. */
struct PrefixEpochRecord {
    std::string id;
    std::string conversation_id;
    std::string turn_id;
    std::string kind;          /* PREFIX_EPOCH_BUMP */
    uint64_t    epoch = 0;
    std::string old_sha256;
    std::string new_sha256;
    std::string reason;
    std::string rendered;      /* event.render(), byte-identical to the ledger */
    uint64_t    created_ns = 0;
};

/*
 * Owns one SQLite database with two auxiliary tables:
 *
 *   conversation(id TEXT PK, created_ns, title)
 *   turn(id TEXT PK, conversation_id, parent_id, role, text, intent,
 *        anchors_json, render_class, created_ns, edited_from, status)
 *
 * `role` and `render_class` are constrained by CHECK, and
 * (conversation_id, created_ns) is indexed for ordered history reads.
 */
class ConversationStore {
public:
    explicit ConversationStore(const std::string& db_path);
    ~ConversationStore();

    ConversationStore(const ConversationStore&) = delete;
    ConversationStore& operator=(const ConversationStore&) = delete;
    ConversationStore(ConversationStore&&) = delete;
    ConversationStore& operator=(ConversationStore&&) = delete;

    /* Serializes a whole turn (read history -> model call -> append) for one
     * conversation id. Reentrant on the same thread; two different conversation
     * ids never block each other. In-process only: it coordinates threads that
     * share this store handle, while SQLite WAL coordinates processes. */
    class TurnLock {
    public:
        TurnLock(ConversationStore& store, std::string_view conversation_id);
        ~TurnLock();

        TurnLock(const TurnLock&) = delete;
        TurnLock& operator=(const TurnLock&) = delete;
        TurnLock(TurnLock&&) = delete;
        TurnLock& operator=(TurnLock&&) = delete;

    private:
        std::shared_ptr<std::recursive_mutex>  mutex_;
        std::unique_lock<std::recursive_mutex> lock_;
    };

    std::string create_conversation(std::string_view title);
    bool has_conversation(std::string_view conversation_id) const;

    /* Most recently active conversation, or an empty optional when the ledger
     * holds none. Activity is the newest turn of a conversation, falling back
     * to its creation time, so resuming keeps appending to the conversation the
     * operator actually used last. The store is project-scoped (one DB per
     * project), so this is "the most recent conversation for this project". */
    std::optional<std::string> most_recent_conversation() const;

    /* Appends a turn. `parent_id` empty means root. Throws std::runtime_error if
     * the parent does not exist in the same conversation. */
    Turn append_turn(std::string_view conversation_id,
                     std::string_view parent_id,
                     Role role,
                     std::string_view text,
                     std::string_view intent,
                     const std::vector<Anchor>& anchors,
                     RenderClass render_class);

    /* Appends at most once for `turn_id`. When a row with that id already
     * exists it is returned unchanged and nothing is written, so two writers
     * that share one logical turn id converge on exactly one row instead of
     * duplicating it. An empty turn_id is rejected: identity is never guessed.
     * `status` is persisted verbatim through TurnStatus. */
    Turn append_turn_once(std::string_view turn_id,
                          std::string_view conversation_id,
                          std::string_view parent_id,
                          Role role,
                          std::string_view text,
                          std::string_view intent,
                          const std::vector<Anchor>& anchors,
                          RenderClass render_class,
                          TurnStatus status = TurnStatus::Complete);

    /* All turns of a conversation in creation order. Throws
     * std::runtime_error("NODATA:chat-row-corrupt:<id>") when a row is corrupt;
     * load_history() is the resilient form that skips and reports it. */
    std::vector<Turn> history(std::string_view conversation_id) const;

    /* Resilient history read: keeps every valid turn and reports each corrupt
     * row as a typed error instead of returning an empty conversation. */
    HistoryLoad load_history(std::string_view conversation_id) const;

    /* Ancestry path root -> from_turn (inclusive). Empty when from_turn is
     * empty or unknown. This is the immutable prefix a branch shares. */
    std::vector<Turn> branch(std::string_view conversation_id,
                             std::string_view from_turn) const;

    /* Creates a child of turn_id carrying new_text. The original turn is never
     * mutated; the child records edited_from = turn_id. */
    Turn edit_turn(std::string_view conversation_id,
                   std::string_view turn_id,
                   std::string_view new_text);

    std::optional<Turn> get_turn(std::string_view turn_id) const;

    /* Project ledger for Conductor intents. Append-only; returns the intent id.
     * Persisting an intent never executes it. */
    std::string append_conductor_intent(std::string_view conversation_id,
                                        const ConductorIntent& intent);

    /* All Conductor intents of a conversation in append order. */
    std::vector<ConductorIntent> conductor_intents(std::string_view conversation_id) const;

    /* Persists structured response annotations for an existing turn. The span
     * is validated first (see validate_response_annotations); on rejection it
     * throws std::runtime_error carrying the typed reason and writes nothing.
     * Reload is exact for key/value/line_start/line_end. */
    void save_turn_annotations(std::string_view turn_id,
                               const std::vector<ResponseAnnotation>& annotations,
                               uint32_t receipt_lines = 0);
    std::vector<ResponseAnnotation> load_turn_annotations(std::string_view turn_id) const;

    /* Persists one critique-turn receipt durably and returns its row.  The row
     * binds the original turn SHA, the reviewer prompt SHA and the typed marker,
     * so a role flip can be audited after the fact.  Append-only. */
    CritiqueReceipt append_critique_receipt(std::string_view conversation_id,
                                            std::string_view turn_id,
                                            std::string_view marker,
                                            std::string_view original_sha256,
                                            std::string_view prompt_sha256);

    /* Every critique receipt of a conversation in append order (reload). */
    std::vector<CritiqueReceipt> critique_receipts(std::string_view conversation_id) const;

    /* Persists one explicit Zone-A PREFIX_EPOCH_BUMP event durably. Requires
     * an existing conversation and an emitted bump event with both prefix
     * SHAs; a silent/unemitted event is rejected with a typed invalid_argument.
     * Append-only; an empty turn_id is allowed when the event is ledger-only. */
    PrefixEpochRecord append_prefix_epoch_event(
        std::string_view conversation_id,
        std::string_view turn_id,
        const PrefixEpochEvent& event);

    /* Every persisted prefix epoch event of a conversation in append order. */
    std::vector<PrefixEpochRecord> prefix_epoch_events(
        std::string_view conversation_id) const;

    /* --- Plan 39 GitHarness DAG mirror hook (additive, default-inert) ------
     * When enabled, every turn persisted through append_turn /
     * append_turn_once / edit_turn (and the fork/rollback/commit helpers built
     * on them) is automatically projected into the shared frontier WAL
     * GitHarnessDag (git_harness_nodes). WAL-only writes: every mirror
     * operation loads/appends/persists through FrontierWalStore and
     * GitHarnessDag; branch forks map to Fork nodes, rollbacks to Abort nodes
     * (abort isolation), and no merge is fabricated without a producer != judge
     * receipt. The mirror is off by default; enable it explicitly or via the
     * CYBER_CONVERSATION_DAG_WAL environment variable. A mirror failure never
     * removes or rewrites the conversation row; the typed result is visible
     * through dag_mirror_last_status(). */
    bool enable_dag_mirror(const std::string& frontier_wal_path,
                           std::string* err = nullptr);
    void disable_dag_mirror() noexcept;
    bool dag_mirror_enabled() const noexcept;
    std::string dag_mirror_wal_path() const;
    std::string dag_mirror_last_status() const;
    std::string dag_mirror_last_node_sha256() const;
    /* Resolves the persisted DAG node mirroring `turn_id`, or empty when the
     * mirror is disabled, absent, or the turn was never mirrored. */
    std::string dag_node_for_turn(std::string_view turn_id) const;

    const std::string& path() const noexcept { return path_; }
    static const char* schema_sql() noexcept;

private:
    Turn insert_turn(std::string_view conversation_id,
                     std::string_view parent_id,
                     Role role,
                     std::string_view text,
                     std::string_view intent,
                     const std::vector<Anchor>& anchors,
                     RenderClass render_class,
                     std::string_view edited_from,
                     std::string_view turn_id = {},
                     TurnStatus status = TurnStatus::Complete);

    std::shared_ptr<std::recursive_mutex> turn_mutex_for(std::string_view conversation_id);

    mutable std::recursive_mutex db_mutex_; /* serializes the one NOMUTEX connection */
    mutable std::mutex           turn_locks_mutex_;
    mutable std::map<std::string, std::weak_ptr<std::recursive_mutex>> turn_locks_;
    sqlite3*    db_ = nullptr;
    std::string path_;
};

/* ============================================================================
 * 3a-bis. Bounded history compilation (the context compiler owns the budget)
 * ============================================================================ */

/*
 * A long conversation is not pasted into a prompt whole. Every turn becomes a
 * weighted context item, the pinned invariants (explicitly pinned turns, turns
 * whose intent is "system", and the most recent `recent_keep` turns) are
 * reserved, and the remaining budget is filled newest-first by
 * cyber::context::select_working_set. The oldest non-pinned turns are therefore
 * the first to be dropped, and the compiled prompt never exceeds the budget
 * unless the pinned set alone does (reported as over_budget, never silent).
 */
struct BoundedHistoryOptions {
    uint64_t                 token_budget = 0; /* model budget; 0 = NODATA:zero-budget */
    std::vector<std::string> pinned_turn_ids;   /* always retained */
    std::size_t              recent_keep = 4;  /* newest turns always retained */
    bool                     summarize_over_budget = false; /* false = drop */
    std::size_t              max_turn_chars = 0; /* 0 = keep each turn whole */
};

struct BoundedHistory {
    std::string              prompt;
    std::vector<std::string> kept_ids;      /* chronological */
    std::vector<std::string> dropped_ids;   /* chronological */
    std::vector<std::string> summarized_ids;/* chronological; empty when dropping */
    uint32_t                 kept      = 0;
    uint32_t                 dropped   = 0;
    uint64_t                 tokens_used = 0;
    uint64_t                 token_budget = 0;
    bool                     over_budget = false;
    std::string              nodata_reason; /* empty on success */
};

BoundedHistory compile_bounded_history(const std::vector<Turn>& turns,
                                       const BoundedHistoryOptions& options);

/* Independent eval of one compaction pass: checks that every pinned turn
 * (explicit pins plus intent=="system") is retained byte-identically in the
 * compiled prompt and that active task context (intent=="task") is neither
 * dropped nor silently lost (kept or summarized). Fails closed on budget
 * violations or missing evidence. */
struct CompactionAudit {
    uint32_t total_turns            = 0;
    uint32_t kept                   = 0;
    uint32_t dropped                = 0;
    uint32_t summarized             = 0;
    uint32_t pinned_expected        = 0;
    uint32_t pinned_recalled        = 0;
    uint32_t pinned_missing         = 0;
    uint32_t pinned_byte_identical  = 0;
    uint32_t tracked_context_total  = 0;
    uint32_t tracked_context_retained = 0;
    uint64_t tokens_used            = 0;
    uint64_t token_budget           = 0;
    bool     over_budget            = false;
    bool     within_budget          = true;
    bool     budget_error           = false; /* typed NODATA or untyped overflow */
    std::string nodata_reason;

    double pinned_recall() const noexcept {
        return pinned_expected == 0 ? 0.0
                                    : static_cast<double>(pinned_recalled) /
                                          static_cast<double>(pinned_expected);
    }
    double retention() const noexcept {
        return tracked_context_total == 0 ? 0.0
                                          : static_cast<double>(tracked_context_retained) /
                                                static_cast<double>(tracked_context_total);
    }
};

CompactionAudit audit_compaction(const std::vector<Turn>& turns,
                                 const BoundedHistoryOptions& options,
                                 const std::vector<std::string>& pinned_ids);

/* Dynamic window-aware history token budget. When `window_tokens == 0`
 * (unknown), defaults safely to kDefaultHistoryTokenBudget (4096) instead of
 * the legacy hardcoded 1024 cap; when known, scales cleanly with the usable
 * window (window - reserve). */
inline constexpr uint64_t kDefaultHistoryTokenBudget = 4096;

uint64_t compute_history_token_budget(uint64_t window_tokens,
                                      uint64_t reserve_tokens = 0,
                                      double history_fraction = 0.25) noexcept;

uint64_t compute_history_token_budget(const cyber::ctxm::LimitRegistry& limits,
                                      std::string_view provider,
                                      std::string_view model,
                                      double history_fraction = 0.25);

/* Prior turns of the same conversation compiled as bounded prompt context
 * using a dynamic window-aware token budget. Dead/rolled-back branches are
 * excluded so they never poison trunk context. */
std::string history_context_for(const ConversationStore& store,
                                std::string_view conversation_id,
                                std::string_view input,
                                uint64_t window_tokens = 0,
                                uint64_t reserve_tokens = 0);

/* ============================================================================
 * 3a-ter. Canonical 7-Stage Turn State Machine & Dual-Mode Talker-Reasoner
 * ============================================================================ */

enum class TurnStage : uint8_t {
    S1_Classify = 0,
    S2_Forage,
    S3_Compile,
    S4_Execute,
    S5_Verify,
    S6_Consolidate,
    S7_Compact
};

const char* turn_stage_name(TurnStage stage) noexcept;
std::optional<TurnStage> parse_turn_stage(std::string_view name) noexcept;

enum class TurnMode : uint8_t {
    ChatFast = 0,
    ChatDeep,
    ControlProposal,
    RndPhased
};

const char* turn_mode_name(TurnMode mode) noexcept;
std::optional<TurnMode> parse_turn_mode(std::string_view name) noexcept;

struct TurnStageTransition {
    bool        ok = false;
    TurnStage   from = TurnStage::S1_Classify;
    TurnStage   to   = TurnStage::S1_Classify;
    std::string reason; /* "OK" on success, "RED:invalid-turn-transition:..." on illegal jump */
};

/* Fail-closed transition table for S1..S7. Legal edges:
 *   S1 -> S2 -> S3 -> S4 -> S5 -> S6 -> S7 -> S1, plus bounded S5 -> S3 retry.
 * Every other jump is rejected. */
bool is_valid_turn_transition(TurnStage from, TurnStage to) noexcept;

/* --- Plan 43 loop guards (REQ-43-03/06/07/08/09) --------------------------
 *
 * The Beyond-ReAct loop is bounded by deterministic guards: a state-delta
 * convergence breaker, a verifier-independence gate, a role-relabel authority
 * fence, a task-scoped tool menu, and an explicit Zone-A prefix epoch. No RNG,
 * no clock, no I/O: identical inputs yield identical decisions and digests.
 * ------------------------------------------------------------------------ */

/* REQ-43-07: state-delta convergence breaker.
 *
 * An edit that changes text but not (failing_test_set_sha, error_signature_sha,
 * file_state_sha) is not progress. The breaker counts consecutive identical
 * triples as N_stagnant and, at the threshold, returns a typed breaker result
 * so the loop stops or escalates instead of retrying the same state forever. */
inline constexpr uint32_t kDefaultDeltaBreakerThreshold = 3;

struct StateDeltaSample {
    std::string failing_test_set_sha;
    std::string error_signature_sha;
    std::string file_state_sha;
};

/* Canonical digest of one sample (length-prefixed fields, stable field order). */
std::string state_delta_sha256(const StateDeltaSample& sample);

enum class DeltaBreakerVerdict : uint8_t { Continue = 0, Tripped };

const char* delta_breaker_verdict_name(DeltaBreakerVerdict verdict) noexcept;

struct DeltaBreakerDecision {
    DeltaBreakerVerdict verdict = DeltaBreakerVerdict::Continue;
    bool        progress    = false; /* the triple differs from the previous turn */
    uint32_t    n_stagnant  = 0;     /* consecutive non-convergent deltas */
    uint32_t    threshold   = kDefaultDeltaBreakerThreshold;
    std::string delta_sha256;
    std::string reason; /* "OK" | "NODATA:delta-breaker-tripped:<n>" */
};

/* Latched observer: the first sample is a baseline, a repeated triple
 * increments N_stagnant, any changed field resets it. Once tripped the result
 * stays tripped until reset(), so a later edit cannot silently resume the loop.
 * A threshold of 0 is unsafe and is replaced by the safe default. */
class StateDeltaBreaker {
public:
    explicit StateDeltaBreaker(
        uint32_t threshold = kDefaultDeltaBreakerThreshold) noexcept;

    DeltaBreakerDecision observe(const StateDeltaSample& sample);
    void                 reset() noexcept;

    bool     tripped() const noexcept { return tripped_; }
    uint32_t n_stagnant() const noexcept { return n_stagnant_; }
    uint32_t threshold() const noexcept { return threshold_; }

private:
    uint32_t                        threshold_;
    uint32_t                        n_stagnant_ = 0;
    bool                            tripped_    = false;
    std::optional<StateDeltaSample> previous_;
};

/* REQ-43-09: verifier independence class (arXiv:2607.13918).
 *
 * k same-model self-checks are not independent certainty. Every verification
 * receipt carries one class; ADOPT is refused when only a same-model
 * correlated judge exists. The first four names are the plan's receipt
 * vocabulary. */
enum class VerifierIndependenceClass : uint8_t {
    DeterministicExternal = 0, /* compile/test/AST/Fortress/TTC: outside the model */
    CrossModelFamily,          /* a different model family judges */
    SameModelRoleFlip,         /* same model, adversarial role flip */
    SameModelCorrelated,       /* same model, same role: a self-check */
    SharedPlane,               /* judge lives in the producer's plane */
    Colliding                  /* producer and judge are the same identity */
};

const char* verifier_independence_class_name(VerifierIndependenceClass cls) noexcept;
std::optional<VerifierIndependenceClass> parse_verifier_independence_class(
    std::string_view name) noexcept;

struct VerifierIdentity {
    std::string model_family; /* "cyber-llama", "opencode-go", "deterministic", ... */
    std::string plane;        /* "L2".."L5" */
};

struct VerifierGateDecision {
    VerifierIndependenceClass cls = VerifierIndependenceClass::SameModelCorrelated;
    bool        independent   = false; /* judge is outside the producer's model+plane */
    bool        adopt_allowed = false;
    std::string reason; /* OK:independent | OK:role-flipped-not-independent |
                         * FAIL:correlated-verifier-only | RED:producer-is-judge |
                         * NODATA:shared-plane-verifier |
                         * NODATA:verifier-identity-absent */
};

VerifierIndependenceClass classify_verifier_independence(const VerifierIdentity& producer,
                                                         const VerifierIdentity& judge,
                                                         bool role_flipped = false) noexcept;

VerifierGateDecision gate_verifier_adoption(const VerifierIdentity& producer,
                                            const VerifierIdentity& judge,
                                            bool role_flipped = false);

/* REQ-43-08: source-conditioned role relabeling (arXiv:2606.05976).
 *
 * A candidate draft under a second-pass disprover is data, not an instruction
 * and not an authority. It is presented under the external audit label, never
 * inside the generator's own <thought> block, and instruction-like spans are
 * quarantined by the untrusted-content guard. Embedded role labels are fenced
 * as data. The pinned policy is never replaced by candidate content. */
inline constexpr std::string_view kExternalCandidateAuditLabel =
    "[EXTERNAL_CANDIDATE_UNDER_AUDIT]";

struct AuditRelabelOptions {
    bool        quarantine_instructions = true;
    std::size_t max_candidate_chars     = 0; /* 0 = no cap */
};

struct RelabeledAuditCandidate {
    std::string              role_label;       /* always kExternalCandidateAuditLabel */
    std::string              raw_content;      /* byte-identical copy of the input */
    std::string              candidate_sha256; /* SHA-256 of the raw bytes */
    std::string              sanitized_content;/* guard output; data only */
    std::string              rendered;         /* role label + sanitized content */
    std::string              rendered_sha256;
    std::vector<std::string> findings;
    std::size_t              escaped_role_lines = 0; /* embedded role labels fenced */
    bool                     quarantined       = false;
    bool                     truncated         = false;
    bool                     grants_authority  = false; /* invariant: always false */
    std::string              reason; /* DATA_ONLY:external-candidate | NODATA:... */
};

RelabeledAuditCandidate relabel_candidate_for_audit(
    std::string_view candidate, const AuditRelabelOptions& options = {});

struct PinnedPolicy {
    std::vector<std::string> clauses;
    std::string              sha256() const; /* canonical digest of the clauses */
};

struct AuditAuthorityDecision {
    bool        admitted_as_data   = false;
    bool        authority_granted  = false; /* invariant: always false */
    bool        policy_unchanged   = true;  /* invariant: pinned policy stays in force */
    bool        injection_detected = false;
    std::string reason; /* OK:data-only | RED:candidate-authority-claim:<n> | NODATA:... */
    std::vector<std::string> findings;
    std::string policy_sha256; /* digest of the policy that stays in force */
    RelabeledAuditCandidate candidate;
};

AuditAuthorityDecision admit_audit_candidate(std::string_view candidate,
                                             const PinnedPolicy& pinned,
                                             const AuditRelabelOptions& options = {});

/* REQ-43-06 / REQ-39-20: task-scoped tool menu.
 *
 * Zone A carries a fixed cache-safe tool subset scoped per task class, never a
 * monolithic MCP dump. The menu is an allowlisted, hard-capped subset of the
 * catalog; an unknown or unavailable requested tool is a typed NODATA and is
 * never offered. shortlist_sha256 binds the exact offered ids. */
struct ScopedToolDefinition {
    std::string id;
    std::string summary;
    uint64_t    token_cost = 0;
    bool        available  = true;
    std::string nodata_reason; /* typed absence when available == false */
};

struct TaskToolMenuOptions {
    std::size_t max_tools              = 24; /* hard menu cap; 0 = offer nothing */
    bool        fail_closed_on_unknown = true;
};

struct TaskToolMenu {
    std::string              task;
    std::vector<std::string> tools_offered; /* canonical (sorted) ids */
    std::vector<std::string> tools_denied;
    std::vector<std::string> denials; /* typed, parallel to tools_denied */
    uint64_t    tokens_offered    = 0;
    uint64_t    tokens_monolithic = 0; /* full catalog cost (CW_43_07 control) */
    std::string shortlist_sha256;      /* over the canonical offered ids */
    bool        bounded     = false; /* the cap clipped the requested menu */
    bool        fail_closed = false; /* an unknown requested tool was denied */
    std::string nodata;             /* typed reason when nothing can be offered */
};

TaskToolMenu compile_task_tool_menu(std::string_view task,
                                    const std::vector<ScopedToolDefinition>& catalog,
                                    const std::vector<std::string>& allowlist,
                                    const TaskToolMenuOptions& options = {});

/* Canonical Zone-A rendering of the scoped menu. Only offered tools are
 * rendered; denied/unknown tools never appear. When `catalog` is supplied its
 * matching summary/token cost annotates each offered entry. */
std::string render_task_tool_menu(const TaskToolMenu& menu,
                                  const std::vector<ScopedToolDefinition>& catalog = {});

/* Monolithic control rendering (all available catalog entries) used for the
 * CW_43_07 token-reduction sensitivity check; never injected by production. */
std::string render_monolithic_tool_catalog(
    const std::vector<ScopedToolDefinition>& catalog);

/* REQ-43-06: task-scoped tool registry (call-time scope authority).
 *
 * TaskToolMenu decides what a task may *see*; this decides what it may *call*.
 * The scope is the same allowlisted, hard-capped subset, resolved once per
 * task/turn, and every call is checked against it. A tool outside the menu is
 * a typed DENY and is never executed; a malformed scope is a typed NODATA and
 * never falls back to the monolithic catalog. With no task configured the
 * gate is a pass-through, so existing callers are unchanged. */
struct TaskScopedToolsConfig {
    std::string              task;
    std::vector<std::string> tool_allowlist;
    std::size_t              max_tools              = 24; /* hard cap 1..64 */
    bool                     fail_closed_on_unknown = true;
    bool                     enforce_on_call        = true;
    bool                     allowlist_explicit     = false;

    /* Canonical JSON round-trip. from_json validates the whole document
     * (unknown field, wrong type, empty task, out-of-range cap) and leaves
     * *out unmodified on failure with a typed NODATA in *err. */
    std::string to_json() const;
    static bool from_json(std::string_view json_text, TaskScopedToolsConfig* out,
                          std::string* err = nullptr);
};

enum class TaskScopeVerdict : uint8_t {
    Allow = 0,
    DenyOutOfScope,
    DenyUnknown,
    NoData,
};

const char* task_scope_verdict_name(TaskScopeVerdict v) noexcept;

struct TaskScopeDecision {
    TaskScopeVerdict verdict = TaskScopeVerdict::NoData;
    bool        allowed     = false;
    bool        enforced    = false;
    std::string tool;
    /* OK:in-scope | OK:enforcement-disabled | DENY:tool-out-of-scope:<id> |
     * DENY:tool-unknown:<id> | NODATA:<reason> */
    std::string reason;
    TaskToolMenu menu;
    bool        fail_closed = false;
    std::string nodata;
};

/* Resolve `tool` against the task-scoped menu. An empty task is
 * NODATA:task-scope-empty; without an explicit allowlist the call gate cannot
 * resolve a bounded menu and is NODATA:task-allowlist-absent (never unbounded).
 * `enforce_on_call == false` is the explicit matched OFF control and allows
 * with OK:enforcement-disabled. */
TaskScopeDecision authorize_task_scoped_tool(
    const TaskScopedToolsConfig& config,
    const std::vector<ScopedToolDefinition>& catalog, std::string_view tool);

/* Deterministic audit receipt (JSON) for one scope decision. Carries
 * "task_scoped_tools":true, the canonical offered ids, token counts, digest,
 * verdict and reason - never the tool arguments. */
std::string task_scope_decision_json(const TaskScopeDecision& decision);

/* Context-budget integration: the scoped menu is charged against the prompt
 * budget before Zone C is sized. `reserve_tokens` is headroom kept for the
 * reply. An over-budget menu is typed, never silently truncated. */
struct TaskToolBudget {
    uint64_t budget_tokens    = 0;
    uint64_t tool_tokens      = 0;
    uint64_t reserve_tokens   = 0;
    uint64_t remaining_tokens = 0;
    bool     fits             = false;
    std::string nodata;
};

TaskToolBudget allocate_task_tool_budget(const TaskToolMenu& menu,
                                         uint64_t context_budget_tokens,
                                         uint64_t reserve_tokens = 0);

/* REQ-43-03: Zone-A immutable prefix + explicit PREFIX_EPOCH_BUMP.
 *
 * The prefix is byte-immutable within a session. A silent mutation is refused;
 * the only accepted mutation path emits an explicit PREFIX_EPOCH_BUMP event
 * carrying the old/new SHA-256 and the operator reason. An identical prefix is
 * a no-op, so the same zone_a_sha keeps its LPM KV hit. */
inline constexpr std::string_view kPrefixEpochBumpEvent = "PREFIX_EPOCH_BUMP";

struct PrefixEpochEvent {
    std::string kind = std::string(kPrefixEpochBumpEvent);
    uint64_t    epoch = 0;
    std::string old_sha256;
    std::string new_sha256;
    std::string reason;
    bool        emitted = false;

    std::string render() const; /* PREFIX_EPOCH_BUMP epoch=<n> old=<sha> ... */
};

struct PrefixMutationResult {
    bool             accepted = false;
    std::string      reason; /* OK:unchanged | RED:zone-a-immutable |
                              * PREFIX_EPOCH_BUMP:<n> | NODATA:bump-reason-absent */
    PrefixEpochEvent event;  /* emitted only on a bump */
};

class PrefixEpochGuard {
public:
    explicit PrefixEpochGuard(std::string_view initial_prefix = {});

    /* Silent mutation: refused when the bytes differ (RED:zone-a-immutable). */
    PrefixMutationResult try_mutate(std::string_view new_prefix);

    /* Explicit mutation: emits PREFIX_EPOCH_BUMP and advances the epoch. An
     * empty reason is refused (a bump is never silent). */
    PrefixMutationResult bump_epoch(std::string_view new_prefix, std::string_view reason);

    const std::string& prefix() const noexcept { return prefix_; }
    std::string        zone_a_sha256() const;
    uint64_t           epoch() const noexcept { return epoch_; }
    const std::vector<PrefixEpochEvent>& events() const noexcept { return events_; }

private:
    std::string                  prefix_;
    uint64_t                     epoch_ = 0;
    std::vector<PrefixEpochEvent> events_;
};

class TurnStateMachine {
public:
    explicit TurnStateMachine(
        TurnMode mode = TurnMode::ChatFast,
        uint32_t delta_breaker_threshold = kDefaultDeltaBreakerThreshold) noexcept;

    TurnStage stage() const noexcept { return stage_; }
    TurnMode  mode() const noexcept { return mode_; }
    bool      show_grounding() const noexcept { return show_grounding_; }
    void      set_show_grounding(bool show) noexcept { show_grounding_ = show; }
    void      set_mode(TurnMode mode) noexcept { mode_ = mode; }

    /* Fail-closed advance: illegal jumps return ok=false with
     * "RED:invalid-turn-transition:<from>-><to>" and leave stage_ unchanged. */
    TurnStageTransition advance_to(TurnStage next);

    /* Hands a signed proposal card into RndPhased mode without mutating state. */
    TurnStageTransition handoff_to_rnd_phased(std::string_view proposal_card);

    /* Plan 43 loop guards. Observing a repeated state delta arms the
     * convergence breaker: once it trips, the bounded S5 -> S3 retry edge is
     * refused with the breaker's typed reason. A recorded verifier decision
     * gates S5 -> S6: a correlated / same-plane / colliding judge cannot ADOPT.
     * Both stay permissive until observations are fed, so existing callers are
     * unchanged. */
    DeltaBreakerDecision observe_state_delta(const StateDeltaSample& sample);
    void                 reset_delta_breaker();
    const StateDeltaBreaker& delta_breaker() const noexcept { return delta_breaker_; }

    VerifierGateDecision record_verifier(const VerifierIdentity& producer,
                                         const VerifierIdentity& judge,
                                         bool role_flipped = false);
    const std::optional<VerifierGateDecision>& verifier_decision() const noexcept {
        return verifier_decision_;
    }

    const std::string& pending_proposal_card() const noexcept { return pending_proposal_card_; }
    const std::vector<TurnStage>& history() const noexcept { return history_; }
    void reset(TurnMode mode = TurnMode::ChatFast);

private:
    TurnMode               mode_;
    TurnStage              stage_ = TurnStage::S1_Classify;
    bool                   show_grounding_ = false;
    std::string            pending_proposal_card_;
    std::vector<TurnStage> history_;
    StateDeltaBreaker      delta_breaker_;
    std::optional<VerifierGateDecision> verifier_decision_;
};

struct TurnRenderOptions {
    TurnMode mode = TurnMode::ChatFast;
    bool     show_grounding = false;
};

struct DualModeTurnView {
    std::string text;           /* fluid chat default, or annotated when show_grounding */
    std::string grounding_meta; /* typed render_class + anchor metadata */
    TurnMode    mode = TurnMode::ChatFast;
    bool        has_proposal = false;
    std::string proposal_card;
};

DualModeTurnView format_dual_mode_turn(std::string_view raw_text,
                                       RenderClass render_class,
                                       const std::vector<Anchor>& anchors,
                                       const TurnRenderOptions& opts = {});

/* ============================================================================
 * 3a-quater. GitHarness-style Turn/Hypothesis Branching over the Turn DAG
 * ============================================================================ */

struct TurnBranch {
    std::string              branch_id;
    std::string              conversation_id;
    std::string              fork_turn_id; /* immutable trunk turn where branch forked */
    std::string              tip_turn_id;  /* current head of this branch */
    std::string              hypothesis;
    bool                     active = true;
    bool                     committed = false;
    bool                     rolled_back = false;
    std::vector<std::string> turn_ids;     /* branch-local turn ids */
};

/* Starts an isolated hypothesis branch anchored at `fork_turn_id`. Existing
 * trunk turns are never modified. */
TurnBranch fork_turn_branch(ConversationStore& store,
                            std::string_view conversation_id,
                            std::string_view fork_turn_id,
                            std::string_view hypothesis);

/* Rolls back a dead hypothesis branch by appending a non-poisoning rollback
 * tombstone on the branch tip. Returns `branch.fork_turn_id` to resume trunk. */
std::string rollback_branch(ConversationStore& store,
                            TurnBranch& branch,
                            std::string_view reason);

/* Commits a verified branch by appending a commit marker turn chained off
 * `branch.tip_turn_id`. Refuses rolled-back or already-committed branches. */
Turn commit_branch(ConversationStore& store,
                   TurnBranch& branch,
                   std::string_view summary);

/* Excludes rolled-back hypothesis branch chains from a history slice so dead
 * branches never poison trunk context. */
std::vector<Turn> filter_live_trunk_turns(const std::vector<Turn>& turns);

/* ============================================================================
 * 3b. Persistent chat session: one conversation_id per session key
 * ============================================================================ */

/*
 * Resumes the conversation mapped to `session_key` in `sessions_db_path`
 * (table chat_session(session_key PK, conversation_id, updated_ns)), creating
 * and recording a new one when the key is empty, unknown, or its conversation
 * no longer exists in the ledger. `reused` (optional) reports whether an
 * existing conversation was continued. An unopenable sessions DB falls back to
 * a fresh conversation: a saved session is never fabricated.
 */
std::string resume_conversation(ConversationStore& store, const std::string& sessions_db_path,
                                std::string_view session_key, std::string_view title,
                                bool* reused);

/* The ONE chat-session mapping path: $CYBER_CHAT_SESSIONS_DB when set, else
 * ".cyber/chat_sessions.db". The CLI, the cockpit and the daemon all continue
 * the same session through this path. */
const char* chat_sessions_db_path() noexcept;

/* Production-callable form of resume_conversation for a new chat turn: it
 * resumes the conversation mapped to `session_key` in chat_sessions_db_path(),
 * creating and recording a new one when the key is empty/unknown or its
 * conversation no longer exists. `reused` (optional) reports whether an
 * existing conversation was continued. Never fabricates a saved session. */
std::string resume_chat_conversation(ConversationStore& store, std::string_view session_key,
                                     std::string_view title, bool* reused);

/* ============================================================================
 * 3c. Read-only SQLite attach (no -wal/-shm mutation)
 *
 * Observers ATTACH a live database as `file:<path>?mode=ro`, so a read never
 * writes the file or its -wal/-shm sidecars. A missing DB, missing table or a
 * drifted schema is a typed NODATA string, never a zero that reads as health.
 * ============================================================================ */

/* control.db: task census plus daemon state. */
std::string read_control_status_ro(const std::string& db_path);

/* control.db: failed/conflicted tasks and failure events (limit 0 -> 8). */
std::string read_failures_ro(const std::string& db_path, std::size_t limit);

/* control.db: one task by id, or a typed absence. */
std::string read_task_ro(const std::string& db_path, std::string_view task_id);

/* goals.db: goal state census and prerequisite backlog. */
std::string read_goals_summary_ro(const std::string& db_path);

/* project_memory.db: bounded record recall (limit 0 -> 5). */
std::string read_project_memory_ro(const std::string& db_path, std::string_view query,
                                   std::size_t limit);

/* ============================================================================
 * 3. Deterministic intent router (no model call)
 * ============================================================================ */

enum class Intent : uint8_t {
    Status = 0,
    TaskLookup,
    Sealed,
    Failures,
    Pause,
    Resume,
    Approve,
    Steer,
    Dispatch,
    Help,
    Unknown
};

const char* intent_name(Intent intent) noexcept;

/* Case-insensitive keyword/grammar match. Never calls a model. */
Intent classify(std::string_view input) noexcept;

/*
 * Callbacks the controller uses for READ intents. Mutating intents never call
 * an actuator: they render a typed PROPOSAL card and (when a store is
 * attached) append the card as a Hypothesis/NoData controller turn.
 */
struct IntentContext {
    std::function<std::string()>                  status_json;
    std::function<std::string(std::string_view)>  task_lookup;
    std::function<std::string()>                  sealed_json;
    std::function<std::string()>                  failures_json;
    std::function<std::string()>                  help_text;

    /* Read-only observation sources used when the matching callback above is
     * empty. They are opened `mode=ro`, so a read never mutates the database
     * or its -wal/-shm sidecars. An empty path is a typed NODATA, never a
     * fabricated value; a present-but-unreadable DB keeps its own typed
     * reason (NODATA:control-db-absent, NODATA:goals-table-absent, ...). */
    std::string control_db_path;
    std::string goals_db_path;

    ConversationStore* store             = nullptr;
    std::string        conversation_id;
    std::string        parent_turn_id; /* advanced when a turn is recorded */

    /* Logical id of the answer turn (see answer_turn_id). When set, the
     * Unknown path records the answer under this id exactly once, so an outer
     * writer that uses the same id cannot duplicate it. Empty keeps the
     * legacy split: the caller owns the answer append. */
    std::string        answer_turn_id;

    /* Canonical finish reason of the provider answer (LlmReply::finish_reason).
     * "length" means the answer was cut by the token bound: it is persisted as
     * a typed truncation (ERROR), never as COMPLETE. Every other value, and
     * empty, leave the outcome untouched. */
    std::string        finish_reason;
};

/* ============================================================================
 * 3d. Grounded open-ended turn (Intent::Unknown)
 *
 * The deterministic harness owns retrieval and grounding; the model is a
 * bounded leaf synthesizer reached through an injected provider callback (in
 * production: ProviderPool). An answer renders as FACT only when it cites a
 * MAG node the harness actually retrieved. Injection is process-global and
 * guarded; bind, use, then unbind.
 * ============================================================================ */

void bind_unknown_turn_provider(std::function<std::string(std::string_view)> provider);
void bind_unknown_turn_mag_lookup(
    std::function<std::vector<std::string>(std::string_view)> lookup);
void bind_unknown_turn_memory_lookup(
    std::function<std::vector<std::string>(std::string_view)> lookup);
void bind_unknown_turn_mag_json(std::string path);
/* Binds the reviewer used for the self-critique of a persisted Controller turn.
 * An empty callback unbinds it. */
void bind_unknown_turn_critique_transport(
    std::function<std::string(std::string_view)> transport);
void bind_critique_transport(
    std::function<std::string(std::string_view)> transport);
bool critique_transport_bound();
void unbind_unknown_turn_sources();

/* One already-resolved source set for the Unknown-turn path.
 *
 * Every member is INJECTED: this path never opens a provider pool, a registry,
 * a MAG file or a UniversalMemory store by itself. In production the caller
 * (cyberd/CLI/MCP) supplies a ProviderPool dispatch as `provider`, the live MAG
 * citation lookup as `mag_lookup`, and a UniversalMemory recall as
 * `memory_lookup`; tests inject deterministic mocks. `mag_json_path` is the
 * read-only MAG fallback used only when `mag_lookup` is empty. */
struct UnknownTurnSources {
    std::function<std::string(std::string_view)>              provider;
    std::function<std::vector<std::string>(std::string_view)> mag_lookup;
    std::function<std::vector<std::string>(std::string_view)> memory_lookup;
    std::string                                              mag_json_path;
    /* Optional reviewer used for the self-critique of a persisted Controller
     * turn (dispatch_critique_turn).  Empty = no reviewer bound: the turn is
     * recorded with "NODATA:critique-transport-unbound" and no receipt, never
     * with a fabricated one. */
    std::function<std::string(std::string_view)>             critique_transport;
};

/* Binds one resolved source set in a single guarded step (an empty callback
 * clears that source). Returns true when a provider is bound; a MAG source may
 * still be absent. Equivalent to the individual bind_* calls above. */
bool bind_unknown_turn_sources(UnknownTurnSources sources);

/* True when a provider is bound (a MAG source may still be absent). */
bool unknown_turn_sources_bound();

/* Process-wide grounding audit counters for the grounded-unknown-turn path.
 * Every verdict branch increments exactly one counter; rejected ungrounded
 * answers and invented citations are visible, never folded into a pass count.
 * `grounding_pipeline_counters()` returns a snapshot; reset is for tests and
 * for the 1,000-turn bars harness. */
struct GroundingPipelineCounters {
    uint64_t turns                    = 0;
    uint64_t grounded_fact            = 0;
    uint64_t grounded_hypothesis      = 0;
    uint64_t no_input                 = 0;
    uint64_t provider_absent          = 0;
    uint64_t mag_absent               = 0;
    uint64_t provider_empty           = 0;
    uint64_t provider_nodata          = 0;
    uint64_t citation_unknown         = 0;
    uint64_t ungrounded_answer        = 0;
    uint64_t ungrounded_for_claim     = 0;
    uint64_t grounded_anchor_citations = 0;

    uint64_t grounded_turns() const noexcept { return grounded_fact + grounded_hypothesis; }
    uint64_t rejected_turns() const noexcept {
        return provider_absent + mag_absent + provider_empty + provider_nodata +
               citation_unknown + ungrounded_answer + ungrounded_for_claim;
    }
};

GroundingPipelineCounters grounding_pipeline_counters();
void reset_grounding_pipeline_counters();

/* Renders the grounded turn without touching the store. No provider ->
 * NODATA:no-provider-available, no citation source -> NODATA:mag-absent,
 * empty provider answer -> NODATA:provider-empty, invented citation ->
 * NODATA:citation-unknown, uncited answer -> NODATA:ungrounded-answer, and a
 * claim sentence that carries no citation of its own (even when another
 * sentence does) -> NODATA:UNGROUNDED_FOR_CLAIM. */
std::string ground_unknown_turn(std::string_view input);

/* --- Structured response annotations -------------------------------------
 *
 * A model answer may carry a trailing Codex-style block:
 *
 *   # Response annotations:
 *   - receipt: <64-hex sha>:12-18
 *   - src/control/conversation.cpp:42: bounded read
 *
 * Each entry is parsed into key/value plus an optional 1-based inclusive line
 * span (0/0 = none). The span is kept verbatim in `value`, so parsing and
 * re-rendering is lossless: parse(render(parse(x))) == parse(x). A receipt sha
 * binds to a ReceiptSha anchor and a path:line binds to a FileLine anchor; the
 * span itself stays attached to the annotation so a reviewer can follow it
 * back to the exact receipt lines.
 * ------------------------------------------------------------------------- */

struct ParsedResponse {
    std::string                     body; /* everything before the marker */
    std::vector<ResponseAnnotation> annotations;
    bool                            has_annotations = false;
};

/* Splits a full model response at the "# Response annotations:" marker. */
ParsedResponse parse_response(std::string_view response);

/* Parses the annotation block (the text after the marker) into entries. */
std::vector<ResponseAnnotation> parse_response_annotations(std::string_view block);

/* Canonical re-rendering: marker line + one "- key: value" line per entry.
 * Spans that were parsed survive byte-for-byte. */
std::string render_response_annotations(const std::vector<ResponseAnnotation>& annotations);

/* Typed anchors bound by the entries: ReceiptSha for a 64-hex receipt and
 * FileLine for path:line (the line span stays part of the annotation). */
std::vector<Anchor> anchors_from_response_annotations(
    const std::vector<ResponseAnnotation>& annotations);

/* Renders AND records the grounded turn; citations become persisted anchors.
 * `parent_turn_id` empty means a root turn. */
std::string ground_unknown_turn_into(ConversationStore& store,
                                     std::string_view conversation_id,
                                     std::string_view parent_turn_id,
                                     std::string_view input);

/* --- One logical turn, one honest row ------------------------------------
 *
 * A grounded turn is persisted under a logical turn id. Both possible writers
 * of one turn (the CLI's outer append and the conversation layer's inner
 * record) use the SAME id, so persistence converges by identity instead of by
 * matching text:
 *
 *   success (Fact/Hypothesis) -> one COMPLETE row: the complete answer.
 *   abort                    -> one INTERRUPTED row: the typed abort reason.
 *   stream/provider failure  -> one ERROR row: the typed reason.
 *   typed NODATA answer      -> one COMPLETE NoData row: the typed reason.
 *
 * A second write for the same id is a no-op that returns the first row. No
 * partial answer text is ever persisted for an abort or a failure.
 * ------------------------------------------------------------------------ */

enum class GroundedOutcome : uint8_t { Complete = 0, Aborted, Failed, NoData };

const char* grounded_outcome_name(GroundedOutcome outcome) noexcept;

struct GroundedTurnRecord {
    std::string     turn_id;
    std::string     text;         /* complete answer or typed reason, never partial */
    std::string     reason;       /* empty on a complete answer */
    GroundedOutcome outcome = GroundedOutcome::NoData;
    RenderClass     render_class = RenderClass::NoData;
    bool            persisted = false; /* false when the conversation is absent */
    bool            duplicate = false; /* this id was already persisted */
    /* Self-review of the persisted Controller turn (critique role-flip).
     * critique_persisted is true only when the audit receipt reached the
     * durable ledger; critique_receipt_id is its row id and critique_reason is
     * "OK" or a typed reason ("NODATA:critique-transport-unbound", ...).
     * Absence is never reported as a successful critique. */
    bool            critique_persisted = false;
    std::string     critique_receipt_id;
    std::string     critique_reason;
};

/* Deterministic id of the answer turn that follows `parent_turn_id`
 * ("<parent>:answer"). Every writer of one turn must use it. Empty parent ->
 * empty: there is no shared identity to converge on, so callers mint one. */
std::string answer_turn_id(std::string_view parent_turn_id);

/* Renders AND records one grounded turn under `turn_id` exactly once. When the
 * id is already persisted the stored turn is returned and the provider is not
 * called again. An empty turn_id is rejected with std::invalid_argument. */
GroundedTurnRecord ground_unknown_turn_recorded(ConversationStore& store,
                                                std::string_view conversation_id,
                                                std::string_view parent_turn_id,
                                                std::string_view input,
                                                std::string_view turn_id);

/* ============================================================================
 * 4. Critique role-flip (self-correction illusion guard)
 * ============================================================================
 *
 * A reviewer that is told an artifact is the assistant's own output can miss a
 * bug it would catch when the identical artifact is attributed to the user
 * (role-label gating).  Whenever the harness asks a model to review its own
 * output, the artifact is therefore re-attributed as Operator-authored behind a
 * typed marker.  The original turn is never mutated: the receipt carries it
 * verbatim plus the SHA-256 of its canonical serialization, so the audit can
 * recover exactly what was flipped.
 *
 * The transformation is deterministic and text-preserving: the artifact body
 * is byte-identical, only its outer attribution changes.  A leading role label
 * is not part of a Turn (the role is a column), so no assistant label can leak
 * into the prompt from this path.
 */

inline constexpr std::string_view kCritiqueRoleFlipMarker = "[CRITIQUE-ROLE-FLIP:v1]";

struct CritiqueTurn {
    std::string prompt;          /* exactly what the reviewer is sent */
    std::string prompt_sha256;   /* SHA-256 of prompt */
    std::string marker;          /* the typed marker line (first line of prompt) */
    Turn        original;        /* untouched source turn, for the audit */
    std::string original_sha256; /* SHA-256 of serialize_turn(original) */
    bool        reattributed = false; /* false when the artifact was already Operator */
};

/* Deterministic critique-turn transformation: the artifact is rendered as an
 * OPERATOR turn prefixed by the typed marker.  Any non-Operator attribution
 * (Controller = the model itself, Tool) is stripped. */
CritiqueTurn make_critique_turn(const Turn& artifact);

/* Renders the critique turn and hands the transformed prompt to `transport`
 * exactly once.  The returned receipt's `prompt` is byte-identical to what the
 * transport received.  An empty transport is rejected: a critique that was
 * never sent must not look like one that was. */
CritiqueTurn dispatch_critique_turn(
    const Turn& artifact,
    const std::function<std::string(std::string_view)>& transport);

/* Persists `receipt` under `conversation_id` in the durable ledger and returns
 * the stored row.  The conversation must exist (foreign key). */
CritiqueReceipt persist_critique_receipt(ConversationStore& store,
                                        std::string_view conversation_id,
                                        const CritiqueTurn& receipt);

/* ============================================================================
 * 4b. Plan 18 conversational bars harness (REQ-A18-01..03)
 *
 * Deterministic 1,000-turn harness over the real conversation, grounding and
 * compaction code paths. It emits a sealed receipt JSON whose deterministic
 * body carries the measured grounding rate, pinned recall, compaction
 * retention and KV/context budget accounting; wall-clock latency telemetry is
 * reported in a separate `volatile_telemetry` block and excluded from
 * receipt_sha256 so repeated runs with a fixed seed seal identically.
 *
 * Verdict vocabulary is exactly OBSERVED / TARGET / NODATA:<reason>; a bare
 * GREEN is never emitted. A violation (ungrounded FACT, citation violation,
 * missing pinned item or missing evidence) fails closed: `ok` is false and
 * the verdict is TARGET or a typed NODATA.
 * ============================================================================ */

inline constexpr std::string_view kChatBarsReceiptSchema = "cyber.chat.bars.receipt.v1";

struct ChatBarsTargets {
    uint32_t turns                 = 1000;
    uint32_t compactions           = 200;
    uint32_t retention_window_pairs = 50; /* operator+controller pairs per window */
    uint64_t token_budget          = 2048;
    uint64_t full_history_budget   = 4096;
    uint32_t recent_keep           = 8;
    uint32_t grounding_min_pct     = 95;
    uint32_t pinned_recall_min_pct = 100;
    uint32_t retention_min_pct     = 90;
    uint64_t tier1_p95_ns_max      = 5ULL * 1000000ULL;    /* 5 ms */
    uint64_t turn_p95_ns_max       = 2000ULL * 1000000ULL; /* 2 s */
};

struct ChatBarsReport {
    bool        ok = false;
    std::string receipt_sha256;
    std::string receipt_body; /* canonical deterministic body that was hashed */
    std::string receipt_json; /* full sealed receipt including volatile telemetry */

    GroundingAudit           sentence_audit;
    GroundingPipelineCounters pipeline;
    uint64_t pipeline_attempts     = 0;
    uint64_t pipeline_grounded     = 0;
    uint64_t pipeline_rejected     = 0;
    uint64_t compaction_runs       = 0;
    uint64_t pinned_expected       = 0;
    uint64_t pinned_recalled       = 0;
    uint64_t pinned_byte_identical = 0;
    uint64_t tracked_context_total = 0;
    uint64_t tracked_context_retained = 0;
    uint64_t budget_violations     = 0;
    uint64_t over_budget_events    = 0;
    uint64_t max_tokens_used       = 0;
    uint64_t stored_turns          = 0;
    uint64_t full_history_turns    = 0;
    uint64_t full_history_pinned_expected = 0;
    uint64_t full_history_pinned_recalled = 0;
    uint64_t full_history_kept     = 0;
    uint64_t full_history_dropped  = 0;
    uint64_t full_history_tokens_used = 0;
    bool     full_history_within_budget = false;

    std::string grounding_verdict;
    std::string pipeline_verdict;
    std::string pinned_verdict;
    std::string retention_verdict;
    std::string budget_verdict;

    /* Wall-clock telemetry (volatile; excluded from receipt_sha256). */
    uint64_t latency_samples       = 0;
    uint64_t tier1_p95_ns          = 0;
    uint64_t turn_p95_ns           = 0;
    uint64_t compaction_p95_ns     = 0;
    std::string latency_verdict;
};

ChatBarsReport run_chat_bars_harness(const ChatBarsTargets& targets = {},
                                     std::string_view seed = "cyber-chat-bars-v1");

std::string execute(Intent intent, IntentContext& ctx, std::string_view arg);

} // namespace cyber::control
