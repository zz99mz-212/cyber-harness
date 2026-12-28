#pragma once

/*
 * Agent history ingest (Plan: user-corpus intelligence).
 *
 * Normalizes the local conversation stores of several agent tools (opencode,
 * codex, antigravity) into one content-addressed ledger so the harness can
 * reason about what a user asked and what was produced, tied to the project
 * each session belongs to.
 *
 * Invariants:
 *   - Sources are always generalized from a caller-supplied root. Nothing in
 *     this module hardcodes a home directory or a user name.
 *   - Every source is FOUND or NODATA:<reason>. A missing store is never
 *     treated as empty-but-ok.
 *   - Source databases are opened READ-ONLY. This module never writes them.
 *   - Only hashes + metadata are stored by default. Text is stored only when
 *     the caller explicitly consents AND the record's privacy class allows it.
 *   - Secrets are redacted before hashing or storage, always.
 */

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::history {

/* ============================================================================
 * 1. Generalized sources
 * ============================================================================ */

struct UserSource {
    UserSource() = default;
    UserSource(std::string id, std::filesystem::path r,
               std::vector<std::string> scope = {})
        : user_id(std::move(id)), root(std::move(r)), only_under(std::move(scope)) {}

    std::string           user_id;
    std::filesystem::path root;
    /* Optional read scope: when non-empty, only records whose worktree/cwd is
     * under one of these roots are imported. Empty imports everything. This
     * bounds a read; it never changes attribution. */
    std::vector<std::string> only_under;
};

enum class StoreKind : uint8_t { Opencode = 0, Codex = 1, Antigravity = 2 };

const char* store_kind_name(StoreKind kind) noexcept;
std::optional<StoreKind> parse_store_kind(std::string_view name) noexcept;

/* Presence of one store for one user. `status` is "FOUND" or "NODATA:<reason>". */
struct SourcePresence {
    std::string           user_id;
    StoreKind             kind = StoreKind::Opencode;
    std::filesystem::path path;
    bool                  found = false;
    std::string           nodata; /* reason token when !found */
};

/* Probes each user root for each known store. Never assumes a home path. */
std::vector<SourcePresence> discover_sources(const std::vector<UserSource>& users);

/* ============================================================================
 * 2. Normalized record
 * ============================================================================ */

struct InteractionRecord {
    std::string user_id;
    std::string project_id;
    /* Pre-alias project id when project_id was rewritten by an alias; empty
     * otherwise. Never a guess: it is the id the source store reported. */
    std::string source_project;
    std::string project_path;
    std::string session_id;
    std::string parent_session_id;
    int64_t     seq   = 0;
    int64_t     ts_ns = 0;
    std::string kind; /* user_prompt | assistant_final | tool_call | normalized kind */
    /* Normalized conversational role: user | assistant | reasoning | system |
     * goal. Empty for records produced by the legacy importers. */
    std::string role;
    uint64_t    chars = 0;
    std::string text_sha256;
    std::string text; /* empty unless consent */
    bool        has_text = false;
};

/* True when a record's privacy class permits text storage under consent.
 * Tool payloads may embed credentials, so their text is never persisted. */
bool record_allows_text(const InteractionRecord& record) noexcept;

/* Replaces key-like tokens with <REDACTED>. Deterministic; never returns a
 * secret. Recognizes sk-* / subq_* keys, api_key/token/secret assignments,
 * bearer credentials, PEM blocks, and 40+ hex runs in a key context. */
std::string redact_secrets(std::string_view text);

/* ============================================================================
 * 2b. Streaming normalization (Plan 30 W0 / REQ-30-01/02)
 * ============================================================================ */

/* Normalized conversational role and record kind. The names are the ones the
 * on-disk ledger uses (`user`, `assistant`, ... / `message`, `final_answer`,
 * ...). */
enum class RecordRole : uint8_t {
    User = 0, Assistant = 1, Reasoning = 2, System = 3, Goal = 4
};

enum class RecordKind : uint8_t {
    Message = 0, FinalAnswer = 1, Commentary = 2, AutoDispatch = 3,
    CronMonitor = 4, SubagentDispatch = 5, GoalCharter = 6, Summary = 7
};

const char* record_role_name(RecordRole role) noexcept;
const char* record_kind_name(RecordKind kind) noexcept;
std::optional<RecordRole> parse_record_role(std::string_view name) noexcept;
std::optional<RecordKind> parse_record_kind(std::string_view name) noexcept;

/* Exact epoch-millisecond normalization. Magnitude wins over column name:
 * >= 1e17 is nanoseconds, >= 1e14 microseconds, >= 1e12 milliseconds, else
 * seconds. Zero and negative values are typed absence (0), never a date.
 * Every branch is integer arithmetic, so a 19-digit nanosecond stamp can
 * never become year 58000. */
int64_t normalize_ts_ms(int64_t raw) noexcept;

struct RecordClass {
    RecordRole role = RecordRole::User;
    RecordKind kind = RecordKind::Message;
};

/* Classifies one conversational row. `source_type` is the agent message type
 * ("user" | "assistant" | "system" | ...), `part_type` is "text" |
 * "reasoning" | "" for a whole message, and `text` is the already-unwrapped
 * body. Automated OpenCode LH2 dispatch briefs and cron monitors are tagged
 * AutoDispatch / CronMonitor; a genuine human prompt stays Message. Nothing
 * is dropped or rewritten because of its class. */
RecordClass classify_record(std::string_view source_type, std::string_view part_type,
                            std::string_view text);

/* Streaming position for one (source_kind, source_path, table_name) stream.
 * `last_rowid` is a SQLite rowid: strictly monotone on an append-only source,
 * so the next run resumes with `WHERE rowid > last_rowid`. */
struct StreamWatermark {
    int64_t  file_inode    = 0;
    int64_t  file_size     = 0;
    int64_t  file_mtime_ns = 0;
    int64_t  last_rowid    = 0;
    int64_t  last_ts_ms    = 0;
    int64_t  last_ordinal  = 0;
    uint64_t rows_ingested = 0;
};

struct StreamOptions {
    bool        store_text = false; /* persist conversational text (redacted) */
    std::size_t batch_rows = 5000;  /* commit boundary; bounded working set */
};

struct StreamStats {
    uint64_t        rows_read       = 0; /* source rows consumed this run */
    uint64_t        records         = 0; /* normalized records emitted */
    uint64_t        inserted        = 0;
    uint64_t        deduped         = 0;
    uint64_t        auto_dispatches = 0;
    uint64_t        peak_rss_mib    = 0; /* VmHWM at return; 0 when unreadable */
    StreamWatermark watermark;
    std::vector<std::string> nodata;
};

/* Peak resident set (MiB) of this process from /proc/self/status VmHWM, or 0
 * when /proc is unavailable. A measurement, never a claim. */
uint64_t peak_rss_mib();

/* ============================================================================
 * 3. Project aliases
 * ============================================================================ */

/* One canonical project and the local roots that belong to it. A session whose
 * worktree/cwd lies under any root is attributed to `canonical_id`. */
struct ProjectAlias {
    std::string              canonical_id;
    std::vector<std::string> roots;
};

using AliasMap = std::vector<ProjectAlias>;

/* Longest matching root wins (ties broken by canonical id). Returns the
 * canonical id, or `source_project` unchanged when no root matches. The caller
 * keeps `source_project` as provenance. */
std::string attribute_project(const AliasMap& aliases, std::string_view path,
                              std::string_view source_project);

/* Builds an alias map from <projects_dir>/<id>/project.toml contexts. Each
 * context contributes its id and its roots (primary first). Unreadable or
 * invalid descriptors are skipped, never guessed. Deterministic: directories
 * are visited in sorted order. */
AliasMap load_alias_map(const std::filesystem::path& projects_dir);

/* Builds an alias map from a documented aliases.tsv. Each non-comment line is
 * `<canonical_id>\t<root>`; repeated canonical ids accumulate roots in file
 * order. A malformed line is skipped. */
AliasMap load_alias_tsv(const std::filesystem::path& tsv);

/* ============================================================================
 * 4. Importers (read-only on the source databases)
 * ============================================================================ */

struct SourceStats {
    StoreKind              kind = StoreKind::Opencode;
    std::string            user_id;
    std::filesystem::path  path;
    bool                   found = false;
    uint64_t               rows  = 0;
    std::vector<std::string> nodata; /* NODATA:<reason> lines */
};

SourceStats import_opencode(const UserSource& user, std::vector<InteractionRecord>& out,
                            const AliasMap& aliases = {});
SourceStats import_codex(const UserSource& user, std::vector<InteractionRecord>& out,
                         const AliasMap& aliases = {});
SourceStats import_antigravity(const UserSource& user, std::vector<InteractionRecord>& out,
                              const AliasMap& aliases = {});

/* ============================================================================
 * 5. Store
 * ============================================================================ */

struct IngestOptions {
    bool store_text = false;
};

struct IngestResult {
    uint64_t    inserted = 0;
    uint64_t    deduped  = 0;
    std::string digest;
};

struct HistoryStats {
    uint64_t users        = 0;
    uint64_t projects     = 0;
    uint64_t sessions     = 0;
    uint64_t interactions = 0;
    uint64_t with_text    = 0;
    uint64_t ingest_runs  = 0;
    std::string digest;
};

struct QueryFilter {
    std::string project;
    std::string kind;
    uint64_t    limit = 100;
};

class HistoryStore {
public:
    explicit HistoryStore(const std::filesystem::path& db_path);
    ~HistoryStore();
    HistoryStore(const HistoryStore&)            = delete;
    HistoryStore& operator=(const HistoryStore&) = delete;

    /* Idempotent: dedupe key is (user_id, session_id, seq, text_sha256). */
    IngestResult ingest(StoreKind source,
                        const std::vector<InteractionRecord>& records,
                        const std::vector<std::string>& nodata,
                        const IngestOptions& options);

    HistoryStats stats() const;
    std::vector<InteractionRecord> query(const QueryFilter& filter) const;

    /* Durable streaming position for one source stream. `watermark` returns a
     * zeroed state when the stream was never seen (typed absence, not a
     * fabricated resume point). A crash between saving rows and their
     * watermark only causes a re-read that INSERT OR IGNORE absorbs; a row is
     * never lost. */
    StreamWatermark watermark(std::string_view source_kind, std::string_view source_path,
                              std::string_view table_name) const;
    void save_watermark(std::string_view source_kind, std::string_view source_path,
                        std::string_view table_name, const StreamWatermark& wm);

    const std::filesystem::path& path() const noexcept { return path_; }
    static const char* schema_sql() noexcept;

private:
    struct Impl;
    Impl*                       impl_ = nullptr;
    std::filesystem::path       path_;
};

/* Full pipeline: discover, import each FOUND store, ingest into one ledger. */
struct IngestReport {
    std::vector<SourceStats> sources;
    uint64_t                 records  = 0;
    uint64_t                 inserted = 0;
    uint64_t                 deduped  = 0;
    std::string              digest;
};

IngestReport run_ingest(const std::filesystem::path& store_db,
                        const std::vector<UserSource>& users,
                        const IngestOptions& options,
                        const AliasMap& aliases = {});

/* Streams one OpenCode v2 store (session_message + session_part) into
 * `store`, strictly by SQLite rowid. At most `batch_rows` normalized records
 * are held at once: the source is never materialized. Each batch is ingested
 * and its watermark persisted before the next batch is read, so a re-run over
 * an unchanged DB reads exactly 0 rows and an append reads exactly the new
 * rows. Returns typed NODATA (never an empty success) when the store is
 * missing or its schema does not match. */
StreamStats stream_opencode(HistoryStore& store, const UserSource& user,
                            const StreamOptions& options = {},
                            const AliasMap& aliases = {});

} // namespace cyber::history
