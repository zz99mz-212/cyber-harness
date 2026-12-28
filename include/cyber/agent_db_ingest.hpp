#pragma once

/*
 * Agent-session database ingest (project-scoped memory).
 *
 * Several agent tools keep their conversation history in local SQLite stores
 * (OpenCode, Codex, Antigravity, ...).  This module reads those stores and
 * writes a NEW, project-scoped ledger so each project owns its full history.
 *
 * Invariants:
 *   - Source databases are opened READ-ONLY (sqlite URI `mode=ro`).  They are
 *     never written, checkpointed or vacuumed.
 *   - No schema is assumed.  Tables and columns are discovered with
 *     `sqlite_master` / `PRAGMA table_info`; a missing table is a typed
 *     `NODATA:<source>:<table-missing>`, never an empty success.
 *   - Secrets are redacted BEFORE hashing or persistence, always.  The output
 *     store and markdown exports never contain a recognized secret.
 *   - Records are content-addressed: sha256 over (source, session, role,
 *     redacted text).  Re-ingesting the same source inserts nothing.
 *   - A session is attributed to a project root from its cwd/path column when
 *     the source exposes one; otherwise it is `UNSCOPED` (never guessed).
 */

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::ingest {

/* ------------------------------------------------------------------ sources */

struct DbSource {
    enum class Kind {
        sqlite_db,  /* .db / .sqlite / .sqlite3 */
        jsonl_log,  /* line-delimited JSON transcript */
    };

    std::string name; /* opencode | codex | antigravity | <file stem> */
    std::string path; /* absolute path to a .db/.sqlite/.jsonl file */
    Kind        kind = Kind::sqlite_db;
};

/* Discovers agent databases under the known per-user roots plus every entry in
 * `extra_paths` (a file or a directory).  WAL/SHM sidecars are skipped, files
 * that are not readable are skipped with a typed reason accumulated into
 * `err`.  Results are deterministic: sorted by (name, path), de-duplicated by
 * canonical path. */
std::vector<DbSource> discover_agent_dbs(const std::vector<std::string>& extra_paths,
                                         std::string* err);

/* Like discover_agent_dbs but ONLY the given paths: no per-user roots are
 * scanned.  Used by `cyber memory ingest --db <store>` so an explicit store
 * cannot silently pull in every default agent database. */
std::vector<DbSource> discover_agent_dbs_at(const std::vector<std::string>& paths,
                                            std::string* err);

/* Schema introspection.  Both open the database read-only.  A missing or
 * unreadable database yields an empty vector (callers render NODATA). */
std::vector<std::string> tables(const std::string& path);
std::vector<std::string> columns(const std::string& path, const std::string& table);

/* ------------------------------------------------------------------ records */

struct IngestedRecord {
    std::string source;
    std::string db_path;
    std::string session_id;
    std::string project_root;
    std::string role;
    std::string kind = "message"; /* message | decoded */
    std::string text;
    int64_t     ts_ms = 0;
    std::string sha256;
};

/* Replaces recognized secrets with `[REDACTED:<kind>]`.  Kinds: api_key,
 * subq_key, aws_key, bearer, env, private_key.  Deterministic and idempotent;
 * never returns a secret. */
std::string redact_secrets(std::string_view text);

struct IngestStats {
    size_t dbs      = 0;
    size_t tables   = 0;
    size_t sessions = 0;
    size_t records  = 0;
    size_t redacted = 0;
    size_t duplicates = 0;
    size_t skipped  = 0;
    size_t decoded_strings    = 0; /* unique decoded strings decided (kept or quarantined) */
    size_t decoded_candidates = 0; /* unique strings >=16 bytes cross-checked against a transcript */
    size_t decoded_matched    = 0; /* candidates found verbatim in the transcript */
    size_t decoded_records    = 0; /* kept records stored with kind="decoded" */
    size_t validated          = 0; /* decoded strings kept in the project-memory records */
    size_t quarantined        = 0; /* decoded strings moved to quarantine_records */
    std::map<std::string, size_t> per_project;
    std::map<std::string, size_t> per_source; /* source name -> records inserted */
    std::map<std::string, size_t> per_db;     /* source path -> records inserted */
    std::map<std::string, size_t> per_kind;   /* kept kind (or "quarantined") -> rows */
    std::map<std::string, size_t> per_role;   /* role -> kept + quarantined rows */
    std::vector<std::string>     nodata;      /* NODATA:<source>:<reason> lines */
    /* Honest outcome flags: a run that was stopped by a cancel/deadline or that
     * refused an over-cap source is never reported as a complete run. */
    bool   cancelled         = false; /* a cancel/deadline stopped this run */
    size_t cancelled_sources = 0;
    size_t too_large_sources = 0;
};

/* ---------------------------------------------------------------- control */

/* Cooperative cancellation for a long ingest run.  Ingest checks the token
 * between rows and batches, so a SIGTERM (or a supervisor deadline) stops the
 * run within a bounded number of rows instead of after the whole source.
 *
 * `ingest_control()` is the process-wide token.  `request_ingest_cancel()` is
 * async-signal-safe (one relaxed atomic store), so a signal handler may call
 * it.  A caller that owns its own shutdown flag can pass an explicit
 * IngestControl to the overload below instead.
 *
 * A cancelled run is always PARTIAL: the rows it committed stay, the
 * per-source watermark stays at the last handled row, and the ingest_receipts
 * table records `status='cancelled'` with the rows ingested and the reason.
 * It is never recorded as a complete source. */
struct IngestControl {
    std::atomic<bool>    cancel{false};
    /* Wall-clock deadline in epoch milliseconds; 0 = no deadline.  Passing it
     * stops the run exactly like a cancel (typed NODATA, partial receipt). */
    std::atomic<int64_t> deadline_epoch_ms{0};

    bool stop_requested() const {
        if (cancel.load(std::memory_order_relaxed)) return true;
        const int64_t dl = deadline_epoch_ms.load(std::memory_order_relaxed);
        if (dl <= 0) return false;
        const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
        return now >= dl;
    }
};

IngestControl& ingest_control();
void request_ingest_cancel();

/* Ingests every source into `out_db` (created if absent, never a source).
 * Tables:
 *   records(project_root, source, session_id, role, ts_ms, text, sha256)
 *   projects(project_root, records, first_ts, last_ts)
 * Idempotent.  On a fatal store error `*err` is `NODATA:<reason>` and `err`
 * is cleared on success. */
IngestStats ingest(const std::vector<DbSource>& sources, const std::string& out_db,
                   std::string* err);

/* Same, with an explicit control token and a bounded source-size cap.
 * `control` may be null (no cancellation).  A source whose file size is over
 * the cap (CYBER_INGEST_MAX_DB_BYTES, default 2 GiB) is refused with
 * `NODATA:source-too-large:<path>:<bytes>>=<cap>` and writes zero rows. */
IngestStats ingest(const std::vector<DbSource>& sources, const std::string& out_db,
                   std::string* err, IngestControl* control);

/* Writes a chronological, redacted transcript for one project to `out_md`.
 * Returns false with a typed `NODATA:<reason>` when the store is unreadable or
 * the project has no records. */
bool export_project_markdown(const std::string& out_db, const std::string& project_root,
                             const std::string& out_md, std::string* err);

/* Which roles a fold keeps.  Project memory is conversation by default:
 * tool and reasoning rows are excluded unless explicitly requested. */
struct FoldFilter {
    bool include_tool      = false;
    bool include_reasoning = false;
    bool include_decoded   = true; /* validated protobuf-prose rows (kind=decoded) */

    /* True when a record with this role/kind is folded. */
    bool keeps(std::string_view role, std::string_view kind) const;
};

/* Folds every project in `out_db` into `<out_dir>/<project>.md` as a
 * chronological, redacted transcript (the shape the harness reads back as
 * project memory).  `out_dir` is created if absent.  `*projects_written`
 * receives the number of transcripts written.  Returns false with a typed
 * `NODATA:<reason>` when the store is unreadable or holds no records. */
bool fold_into_project_memory(const std::string& out_db, const std::string& out_dir,
                              size_t* projects_written, std::string* err,
                              const FoldFilter& filter = {});

/* ------------------------------------------------------------------ query */

struct MemoryRecord {
    std::string project_root;
    std::string source;
    std::string session_id;
    std::string role;
    std::string kind;
    std::string text;
    std::string sha256;
    int64_t     ts_ms = 0;
};

struct MemoryQuery {
    std::string project; /* empty = every project */
    std::string kind;    /* empty = every kind */
    std::string role;    /* empty = every role */
    size_t      limit = 100;
};

/* Reads project memory from `out_db` in chronological order.  Returns false
 * with `NODATA:<reason>` when the store is unreadable or has no records table. */
bool query_records(const std::string& out_db, const MemoryQuery& query,
                   std::vector<MemoryRecord>* rows, std::string* err);

struct MemoryStats {
    size_t records     = 0;
    size_t projects    = 0;
    size_t sessions    = 0;
    size_t sources     = 0;
    size_t quarantined = 0;
    int64_t first_ts   = 0;
    int64_t last_ts    = 0;
    std::map<std::string, size_t> per_project;
    std::map<std::string, size_t> per_kind;
    std::map<std::string, size_t> per_role;
    std::map<std::string, size_t> per_source;
};

/* Aggregate counters for `out_db`.  Same NODATA contract as query_records. */
bool memory_stats(const std::string& out_db, MemoryStats* stats, std::string* err);

/* ------------------------------------------------------------ traceability */

/* Canonical payload a signed prompt receipt commits to:
 *   cyber.trace.receipt.v1\n
 *   prompt_id=<len>:<value>\n receipt_id=<len>:<value>\n
 *   receipt_status=<len>:<value>\n
 * Byte-length framing means a shifted field boundary can never collide with a
 * different receipt.  Producers sign this string (auth::sign_envelope) and the
 * traceability reader re-derives it from the stored metadata before asking
 * auth::verify_envelope.  Shared here so signer and verifier cannot drift. */
std::string canonical_trace_receipt_payload(std::string_view prompt_id,
                                           std::string_view receipt_id,
                                           std::string_view receipt_status);

/* MCP tool names for the memory surface.  One source of truth for the server
 * dispatch (src/surfaces/cyber_mcp.cpp) and the tests. */
inline constexpr const char* kMcpMemoryIngestTool = "harness_memory_ingest";
inline constexpr const char* kMcpMemoryStatsTool  = "harness_memory_stats";
inline constexpr const char* kMcpMemoryQueryTool  = "harness_memory_query";

} // namespace cyber::ingest
