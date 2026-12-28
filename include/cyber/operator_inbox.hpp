#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/*
 * Operator question/answer intake (Wave 3, CTL-09 shape).
 *
 * The harness asks; the operator answers; an answer can decompose into child
 * questions. Everything is durable in one SQLite database:
 *
 *   questions(id PK, text, normalized, context, project, asked_ns, answer,
 *             answered_ns, priority, state, expire_reason, expired_ns, seq)
 *
 * Dedupe is by normalized text (trimmed, whitespace-collapsed, lowercased)
 * among open questions: asking the same thing twice returns the first row
 * instead of creating a duplicate.
 *
 * Waiting is a pollable cursor, never a blocking sleep: `poll(cursor)` returns
 * the highest-priority pending question the cursor has not delivered yet, or
 * an empty optional. The caller owns the loop and its pacing.
 *
 * Expiry is typed (`ExpireReason`), never a silent delete: an expired row
 * keeps its text, answer trail and reason.
 *
 * `canonical_receipt()` is a SHA-256 over a length-prefixed, ordered encoding
 * of every row, so two runs over the same state produce the same receipt.
 */

namespace cyber::inbox {

struct Question {
    std::string id;
    std::string text;
    std::string context;
    std::string project;
    uint64_t    asked_ns    = 0;
    std::string answer;
    uint64_t    answered_ns = 0;
    int         priority    = 0;
};

enum class ExpireReason : uint8_t { Superseded = 0, Stale, Cancelled };

const char* expire_reason_name(ExpireReason reason) noexcept;
std::optional<ExpireReason> parse_expire_reason(std::string_view name) noexcept;

/* Trim, collapse internal whitespace runs to one space, lowercase. */
std::string normalize_question_text(std::string_view text);

/*
 * Splits an answer into child-question texts on numbered/bulleted list
 * markers (`1.`, `2)`, `-`, `*`, `+`, `•`) at the start of a line (after
 * optional indentation). Continuation lines belong to the current item. An
 * answer with no marker yields the whole trimmed answer as one item. Empty
 * items are dropped.
 */
std::vector<std::string> split_answer_items(std::string_view answer);

struct AskResult {
    Question question;
    bool     created = false; /* false when deduped onto an existing open row */
};

/* Caller-owned cursor for `OperatorInbox::poll`. No clock, no thread. */
struct WaitCursor {
    std::vector<std::string> seen;

    bool has_seen(std::string_view id) const;
};

class OperatorInbox {
public:
    explicit OperatorInbox(const std::string& db_path);
    ~OperatorInbox();

    OperatorInbox(const OperatorInbox&) = delete;
    OperatorInbox& operator=(const OperatorInbox&) = delete;
    OperatorInbox(OperatorInbox&&) noexcept;
    OperatorInbox& operator=(OperatorInbox&&) noexcept;

    bool is_open() const;
    const std::string& path() const noexcept;

    /* Creates an open question, or returns an existing open question with the
     * same normalized text (created=false). */
    AskResult ask(std::string_view text,
                  std::string_view context,
                  std::string_view project,
                  int priority = 0);

    /* Records the answer and closes the question. Returns false when the id is
     * unknown or the question is no longer open. */
    bool answer(std::string_view id, std::string_view answer);

    /* Answers `id`, then creates child questions from the answer's list items.
     * Returns every child (created or deduped), in item order. Empty when the
     * parent is unknown, not open, or the answer has no non-empty item. */
    std::vector<Question> decompose_answer(std::string_view id, std::string_view answer);

    /* Open questions ordered by priority (desc), asked_ns (asc), seq (asc).
     * `limit == 0` means no limit. */
    std::vector<Question> pending(std::size_t limit = 0) const;

    /* Next pending question not yet delivered to `cursor`; advances the
     * cursor on success. Pollable: never sleeps. */
    std::optional<Question> poll(WaitCursor& cursor) const;

    std::optional<Question> get(std::string_view id) const;

    /* Marks an open question expired with a typed reason. Keeps the row. */
    bool expire(std::string_view id, ExpireReason reason, std::string_view detail = {});

    /* Typed reason token for an expired question ("superseded", "stale",
     * "cancelled"), or empty when the question is not expired/unknown. */
    std::string expiry_reason(std::string_view id) const;

    /* "open", "answered", "expired" or "missing". */
    std::string state_of(std::string_view id) const;

    std::size_t count() const;
    std::size_t count_in_state(std::string_view state) const;

    /* SHA-256 over every row in seq order as length-prefixed fields. Stable
     * across processes and reopens for the same durable state. */
    std::string canonical_receipt() const;

    static const char* schema_sql() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace cyber::inbox
