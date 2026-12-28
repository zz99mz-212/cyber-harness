#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "cyber/universal_memory.hpp"

/*
 * Session Bus - durable cross-session / cross-project understanding.
 *
 * Several sessions (and later several projects) run at once.  When one
 * session discovers something another is pursuing, the finding must travel
 * to it and be usable.  The bus is one append-only SQLite ledger shared by
 * every session on a host:
 *
 *   publish()   appends a Finding.  A Finding is never edited or deleted.
 *               Its `id` is a content SHA; publishing the same content
 *               twice returns the same id and inserts nothing.
 *   subscribe() reads findings on a topic (or in a project) after a time.
 *   inbox()     reads findings published by OTHER sessions since the
 *               reader's own cursor; advance_cursor() moves the cursor.
 *   conflicts() pairs findings on the same topic whose text contradicts
 *               (same problem, different result).  They are surfaced for a
 *               human/agent decision and never auto-merged.
 *   absorb_into() copies unabsorbed findings into Universal Memory as
 *               Candidate units and records the absorption exactly once.
 *
 * Append-only correction
 * ----------------------
 * A mistake is fixed by publishing a FindingKind::Correction whose
 * `supersedes` points at the earlier id.  The earlier row stays intact;
 * readers follow the pointer.  Absorbed state lives in its own table, so
 * even absorption never mutates a finding row.
 *
 * Content identity
 * ----------------
 *     id = SHA256("bus-finding-v1\n" || f("kind", n) || f("project", p) ||
 *                                   f("topic", t) || f("text", x) ||
 *                                   f("evidence", e) || f("tags", g) ||
 *                                   f("supersedes", s))
 *
 * `session` and `created_ns` are deliberately excluded: the same finding
 * published by two sessions is one row, and the first publisher is kept.
 *
 * Ordering is always deterministic: created_ns descending, then id ascending.
 */

namespace cyber::bus {

enum class FindingKind { Discovery = 0, Decision = 1, Failure = 2, Correction = 3, Question = 4, Count = 5 };

/* Stable lowercase name for tables and reports. */
const char* to_string(FindingKind kind) noexcept;

struct Finding {
    std::string id; /* content sha (see identity above) */
    std::string session;
    std::string project;
    std::string topic;
    std::string text;
    std::string evidence;
    FindingKind kind = FindingKind::Discovery;
    uint64_t created_ns = 0;
    std::vector<std::string> tags;
    std::string supersedes;
};

class SessionBus {
public:
    SessionBus();
    ~SessionBus();
    SessionBus(const SessionBus&) = delete;
    SessionBus& operator=(const SessionBus&) = delete;
    SessionBus(SessionBus&&) noexcept;
    SessionBus& operator=(SessionBus&&) noexcept;

    /* Opens (creating if needed) the shared ledger at `path`. */
    bool open(const std::string& path, std::string& err);
    void close();
    bool is_open() const;

    /* Appends `finding` and returns its id.  `created_ns` is stamped when
     * zero.  Identical content returns the existing id and inserts nothing.
     * A non-empty `supersedes` must name an existing finding.  `finding.id`
     * is ignored (recomputed). */
    std::string publish(const Finding& finding, std::string& err);

    /* Findings whose topic OR project equals `topic_or_project` and whose
     * created_ns is strictly greater than `since_ns`, newest first.  k == 0
     * returns no rows (the umem convention); k == SIZE_MAX returns all. */
    std::vector<Finding> subscribe(const std::string& topic_or_project, uint64_t since_ns,
                                   std::size_t k) const;

    /* Findings published by sessions other than `session`, strictly newer
     * than that session's cursor, newest first.  An unknown session has
     * cursor zero. */
    std::vector<Finding> inbox(const std::string& session, std::string& err) const;

    /* Moves `session`'s cursor forward to at least `ns`.  Cursors never move
     * backwards: a smaller `ns` is accepted but ignored.  Returns false when
     * the bus is closed or `session` is empty. */
    bool advance_cursor(const std::string& session, uint64_t ns);

    /* Cursor value for `session` (zero when unset / closed). */
    uint64_t cursor(const std::string& session) const;

    /* Pairs (earlier, later) of findings on the same topic whose text is
     * contradictory: high token overlap (same problem) but opposite polarity
     * (different result).  Pairs already resolved by a supersede pointer are
     * not reported.  Ordered by topic then the two ids.  Never merges. */
    std::vector<std::pair<Finding, Finding>> conflicts() const;

    /* Copies every unabsorbed finding into `memory` as a Candidate unit and
     * records the absorption exactly once.  The unit's project is the
     * finding's project, or `project` when the finding has none.  The source
     * session is part of the unit's evidence.  Re-running absorbs nothing. */
    bool absorb_into(umem::UniversalMemory& memory, const std::string& project, std::string& err);

    /* True when `id` has been absorbed. */
    bool is_absorbed(const std::string& id) const;

    /* Total finding rows (0 when closed). */
    std::size_t count() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/*
 * BusSink - the production caller of SessionBus::publish().
 *
 * Conductor/pipeline code reports what happened without knowing the finding
 * encoding:
 *
 *   sealed cycle     -> Discovery
 *   refused cycle    -> Failure (the reason is in the text and evidence)
 *   research artifact-> Discovery (SUPPORTED), Failure (REFUTED) or Question
 *
 * Findings are append-only and content-deduped by publish(): reporting the
 * same outcome twice inserts nothing.  A mistake is fixed with
 * record_correction(), which publishes a Correction whose `supersedes`
 * points at the earlier id - the earlier row is never edited.
 */
class BusSink {
public:
    explicit BusSink(SessionBus& bus) noexcept;

    bool is_ready() const noexcept;

    std::string record_cycle(const umem::CycleRecord& cycle, std::string& err);
    std::string record_artifact(const umem::ResearchRecord& artifact, std::string& err);

    /* Publishes a Correction superseding `supersedes`.  The corrected text is
     * the artifact's result (or NODATA:no-result).  Returns the new id. */
    std::string record_correction(const umem::ResearchRecord& artifact,
                                  const std::string& supersedes, std::string& err);

    /* Findings on a topic (or in a project) newer than `since_ns`, newest
     * first.  This is the Survey read side. */
    std::vector<Finding> survey(const std::string& topic_or_project, uint64_t since_ns,
                               std::size_t k) const;

private:
    SessionBus* bus_ = nullptr;
};

} // namespace cyber::bus
