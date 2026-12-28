#pragma once

/*
 * MemoryQuery - bounded, read-only reader over an ingested agent-memory store
 * (the `records` / `projects` ledger written by cyber::ingest into
 * `/tmp/opencode/agent_memory.db` and friends).
 *
 * Invariants:
 *   - The store is opened READ-ONLY (sqlite URI `mode=ro`).  Nothing is ever
 *     created, written, checkpointed or vacuumed; a read-only store stays
 *     byte-identical.
 *   - The schema is introspected, never assumed.  The legacy layout
 *     `records(project_root, source, session_id, role, ts_ms, text, sha256)`
 *     and the newer one (`kind` column plus a `quarantine_records` table) are
 *     both accepted.  A missing column is a documented fallback:
 *         kind absent      -> every record is `message`
 *         projects absent  -> project names are derived from records
 *         text absent      -> text searches return NODATA, rows still read
 *     A missing table is a typed `NODATA:<reason>`, never an empty success.
 *   - Every query is bounded: a LIMIT is always applied (hard cap
 *     kMaxLimit), and each row's text is capped at kMaxRowText bytes.
 *     Unfiltered reads walk rowid order so they stop after the limit; a
 *     project/source/role/kind/time predicate is an index-friendly scope.
 *   - Raw record text is only ever returned through query()/fts_search(),
 *     capped and marked when truncated.  project_summary() returns counts and
 *     timestamps only - never record text.
 */

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace cyber::memory {

/* One record as read from the store.  `kind` is "message" for legacy rows
 * written before the column existed. */
struct MemoryRecord {
    std::string project_root;
    std::string source;
    std::string session_id;
    std::string role;
    std::string kind;
    std::string text;
    int64_t     ts_ms = 0;
};

/* Filter fields are ANDed.  Empty strings and non-positive timestamps mean
 * "no constraint".  `limit` is capped at MemoryQuery::kMaxLimit. */
struct MemoryFilter {
    std::string project;
    std::string source;
    std::string role;
    std::string kind;
    std::string text_contains;
    int64_t     since_ms = 0;
    int64_t     until_ms = 0;
    size_t      limit    = 100;
};

class MemoryQuery {
public:
    static constexpr size_t kMaxLimit  = 1000; /* hard cap on rows returned */
    static constexpr size_t kMaxRowText = 4096; /* bytes of text per row */

    MemoryQuery();
    ~MemoryQuery();
    MemoryQuery(const MemoryQuery&)            = delete;
    MemoryQuery& operator=(const MemoryQuery&) = delete;
    MemoryQuery(MemoryQuery&&) noexcept;
    MemoryQuery& operator=(MemoryQuery&&) noexcept;

    /* Opens `path` read-only.  Returns false with a typed `NODATA:<reason>`
     * on failure (a path that does not exist is `NODATA:db-absent`, never
     * created); `err` is cleared on success. */
    bool open(const std::string& path, std::string* err);

    bool is_open() const noexcept;

    /* Reads records matching `filter`.  A non-empty text_contains is a MATCH
     * against records_fts (bm25-ranked) whenever that FTS5 index is an
     * external-content index over records with shared rowids; the remaining
     * filters still apply through the rowid join.  Without such an index it is
     * a bounded LIKE, as before.  On a read error the already-read rows are
     * returned with `err` set; on success `err` is cleared. */
    std::vector<MemoryRecord> query(const MemoryFilter& filter, std::string* err) const;

    /* Distinct project roots, sorted.  Falls back to records when the
     * `projects` table is absent. */
    std::vector<std::string> projects(std::string* err) const;

    /* Records per source name, sorted by name. */
    std::map<std::string, size_t> per_source(std::string* err) const;

    /* Full-text search, one capped snippet per line, ranked by bm25 with a
     * rowid tie-break (so repeated runs are byte-identical).  Requires an
     * FTS5 index: an empty/whitespace/punctuation-only query is
     * `NODATA:empty-query`, and a store without an FTS5 table is
     * `NODATA:fts-unavailable` - never a crash, an empty success or a silent
     * LIKE rescan.  `limit` 0 means the default 100 and is clamped to
     * kMaxLimit (1000). */
    std::string fts_search(const std::string& query, size_t limit, std::string* err) const;

    /* Counts per source/role/kind plus first/last timestamp for `project`,
     * and the quarantine row count when the store has quarantine_records.
     * Contains no record text.  Returns false with `NODATA:<reason>` when the
     * project is unknown or the store has no records table. */
    bool project_summary(const std::string& project, std::string* out,
                         std::string* err) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace cyber::memory
