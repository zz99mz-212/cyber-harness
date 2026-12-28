#pragma once

// Native-gap ledger.
//
// The harness reviews every project it has touched (project memory
// transcripts, agent-session databases, the workspace index and its own
// sibling harness roots) and asks one question: what did those harnesses have
// to do BY HAND that this harness should do NATIVELY?  The answer is a typed,
// ranked gap ledger that the self-ideation / discovery loops consume, so the
// human only has to ideate.
//
// Nothing here is a capability claim.  A gap is an observation with evidence;
// a severity is a MODEL; a disposition is a routing tag.  When a source was
// not looked at, the report says `NODATA:<source>:<reason>` - it is never
// silently skipped, and a capability is never called missing unless the local
// harness vocabulary was actually read.
//
// Signal taxonomy (deterministic, bounded):
//   ProjectSession  a project-memory transcript: a request the harness could
//                   not satisfy, or a capability the operator had to hand-build
//                   (markers: cannot, could not, unsupported, not supported,
//                   no tool, missing, failed, manually, by hand, hand built,
//                   myself, had to, i wrote, i built).
//   OperatorPrompt  a repeated operator correction in the same transcript
//                   (markers: no, wrong, instead, must, again).  Corrections
//                   are clustered by token Jaccard >= 0.5, representative
//                   first, so paraphrases of one theme become one gap.
//   HarnessCode     a capability manifest entry or include/cyber header that
//                   exists in another harness root but not in harness_roots[0]
//                   (the local harness).  Requires both sides to have been
//                   read (manifest or include dir present).
//   WorkspaceRepo   a workspace-index module (first `::` segment of a symbol
//                   qname) with no counterpart in the local harness vocabulary.
//   AgentDatabase   a Failure/Correction finding on the session bus.
//   OperatorPrompt / ProjectSession source assignment: a correction line is
//                   OperatorPrompt; a blocked / hand-built line is
//                   ProjectSession.  Merged gaps keep the strongest source
//                   (HarnessCode > WorkspaceRepo > AgentDatabase >
//                   ProjectSession > OperatorPrompt).
//
// Severity (documented MODEL, not a measurement):
//   r = recurrence (observations merged into the gap)
//   p = number of independent projects
//   a = 1 when any observation blocks autonomy, else 0
//   severity = 0.45*min(1, r/5) + 0.35*min(1, p/3) + 0.20*a   (6 decimals)
// Ranking is severity descending, then gap id ascending.
//
// Disposition (routing tag, documented rule):
//   Deferred     no routable evidence (empty source_path or target_module);
//   UpgradeSelf  HarnessCode, or a WorkspaceRepo module with no local
//                counterpart, or a transcript/bus gap whose text names the
//                harness (cyber, harness, opencode, cyberd, self-check, build);
//   ProjectOnly  everything else - a correction about one project's own work.
//
// Identity: a gap id is SHA-256("gap-v1\n" + canonical fields + sorted
// signals); the report sha256 covers the ranked gaps, the sorted NODATA lines
// and the dropped count.  Two equal inputs produce byte-identical output.
//
// target_module is a routing hint (MODEL, never a claim): "include/cyber" for
// a harness-capability gap and "src/control" for a project/session/workspace/
// bus gap.
//
// Continuous operation: GapLedger is an append-only JSONL ledger with
// cross-run dedupe by gap id (a repeat appends an occurrence record, never a
// second row).  run_incremental keeps mtime:size:sha256 cursors per input but
// decides on the content identity (size:sha256), so a second call with
// unchanged inputs - or with only a touched mtime - does no work and returns an
// empty report.

#include <cstddef>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "cyber/self_ideation.hpp"

namespace cyber::gaps {

enum class GapSource {
    ProjectSession = 0,
    AgentDatabase,
    WorkspaceRepo,
    HarnessCode,
    OperatorPrompt,
    Count
};

// Stable lowercase name for ledgers and markdown.
const char* to_string(GapSource source) noexcept;

enum class GapDisposition { UpgradeSelf = 0, ProjectOnly, Deferred, Count };

const char* to_string(GapDisposition disposition) noexcept;

struct NativeGap {
    std::string id; /* content sha */
    std::string capability;
    std::string evidence;
    std::string project, source_path;
    GapSource source = GapSource::ProjectSession;
    double severity = 0;
    std::vector<std::string> signals;
    std::string target_module;
    GapDisposition disposition = GapDisposition::Deferred;
};

// Deterministic routing tag for one gap, from its source and kind: Deferred
// when it has no routable evidence (empty source_path or target_module);
// UpgradeSelf for HarnessCode/WorkspaceRepo, or harness-naming text;
// ProjectOnly otherwise.
GapDisposition classify(const NativeGap& gap);

struct GapInputs {
    // Transcripts as produced by fold_into_project_memory (full text, not paths).
    std::vector<std::string> project_memory_md;
    std::string workspace_db;
    std::string session_bus_db;
    // harness_roots[0] is THIS harness; every other root is a sibling harness.
    std::vector<std::string> harness_roots;
    size_t max_gaps = 200; /* 0 = unbounded (umem convention) */
};

struct GapReport {
    std::vector<NativeGap> gaps;
    std::map<std::string, size_t> by_capability;
    std::vector<std::string> nodata;
    std::string sha256;
    size_t dropped = 0; /* gaps removed by max_gaps truncation */
};

// Bounded reads and caps (documented, enforced):
//   transcripts: 4000 lines, 512 bytes per line;
//   manifests: 512 lines, 256 bytes per capability; 512 headers per root;
//   databases: 50000 workspace symbol rows, 20000 bus findings;
//   at most 4096 distinct capabilities and 32 signals per gap.
// A source that is not supplied is NODATA:<source>:no-...; an unreadable one
// is NODATA:<source>:unreadable:<path>.  Database handles are opened
// READ-ONLY (SQLite `SQLITE_OPEN_READONLY`) and never written.
// `*err` is cleared on success; with no gap at all it is `NODATA:no-gaps`
// while the (empty, hashed) report is still returned.
GapReport analyze(const GapInputs& inputs, std::string* err);

// Writes one JSON object per gap to `jsonl_path` and a ranked markdown table
// (plus evidence and NODATA sections) to `md_path`.  Returns false with
// `NODATA:ledger-unwritable:<path>` when a file cannot be opened.
bool write_gap_ledger(const GapReport& report, const std::string& jsonl_path,
                      const std::string& md_path, std::string* err);

/* ============================================================================
 * Continuous operation
 * ========================================================================== */

// Append-only JSONL ledger.  Records:
//   {"op":"gap", ...full NativeGap..., "occurrence":N,"promoted":false}
//   {"op":"occurrence","id":"..."}     a repeated gap was observed again
//   {"op":"promote","id":"..."}        a human/loop accepted the gap
// On open the file is folded in order.  A gap id is one row; a repeat never
// adds a row.  The first disposition recorded for an id wins.  An id that is
// already promoted is never returned by pending().  Malformed lines fail the
// open with `NODATA:ledger-malformed:<line>` and are never truncated away.
class GapLedger {
public:
    GapLedger();
    ~GapLedger();
    GapLedger(const GapLedger&) = delete;
    GapLedger& operator=(const GapLedger&) = delete;
    GapLedger(GapLedger&&) noexcept;
    GapLedger& operator=(GapLedger&&) noexcept;

    bool open(const std::string& path, std::string& err);
    void close();
    bool is_open() const;

    // Appends every gap in the report; repeats increment the occurrence count.
    bool append(const GapReport& report, std::string& err);

    // Unpromoted gaps, severity desc then id asc.  limit == 0 returns all.
    std::vector<NativeGap> pending(size_t limit) const;

    // Marks `id` promoted (append-only record).  Idempotent: a second call for
    // an already-promoted id writes nothing.  Unknown id is
    // `NODATA:ledger-unknown-id:<id>`.
    bool promote(const std::string& id, std::string& err);

    // A failed self-upgrade: appends a baseline record and increments the
    // attempt counter; the gap is never promoted.  Backoff is exponential
    // (upgrade_backoff_ms).  After kMaxUpgradeAttempts the gap is parked: no
    // further record is written (`NODATA:ledger-parked:<id>`) and
    // to_invention_seeds no longer emits it, so there is no infinite immediate
    // retry.  Unknown id is `NODATA:ledger-unknown-id:<id>`.
    bool record_upgrade_failure(const std::string& id, const std::string& reason,
                                std::string& err);

    // Failed-upgrade attempt count for one id (0 when unknown/none).
    std::size_t attempts(const std::string& id) const;

    // True once attempts(id) >= kMaxUpgradeAttempts.
    bool parked(const std::string& id) const;

    // Content digest of the distinct ledger rows (id, capability, severity,
    // source, disposition, target module, promoted).  Occurrences and baseline
    // attempts are excluded, so re-appending an identical report or promoting
    // an already-promoted id leaves it unchanged.
    std::string content_sha() const;

    // Distinct gap rows (not occurrences).
    size_t count() const;

    // Observation count for one gap id (0 when unknown).  Extension accessor.
    size_t occurrences(const std::string& id) const;

    // Recorded disposition for one id (Extension accessor; Deferred when
    // unknown).
    GapDisposition disposition(const std::string& id) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Per-input cursor: key -> "<mtime_ns>:<size>:<sha256>" for files and
// "text:<sha256>" for in-memory transcripts.  Transcript keys are
// content-addressed ("transcript:<project>:<sha256>"), so two transcripts of
// one project never collide and a reordered input list does not invalidate the
// cursor.  Persisted as tab-separated lines.  A missing cursor file is an
// empty cursor (first run), never an error.
struct GapCursor {
    std::map<std::string, std::string> entries;

    bool unchanged(const std::string& key, const std::string& stamp) const;
    void set(const std::string& key, std::string stamp);

    bool save(const std::string& path, std::string* err) const;
    static GapCursor load(const std::string& path, std::string* err);
};

// Work counters for one run_incremental call (never hashed into the report).
// `inputs` counts the supplied input units (transcripts + database files +
// harness roots); `scanned` counts the ones re-read; `unchanged` the ones the
// content cursor skipped.  A fully unchanged call has scanned == 0.
struct GapScanStats {
    std::size_t inputs = 0;
    std::size_t scanned = 0;
    std::size_t unchanged = 0;
};

// Backoff before the next upgrade attempt after failure number `attempt`
// (1-based).  Exponential from kUpgradeBackoffBaseMs: 1000, 2000, 4000 ms;
// 0 once the gap is parked (attempt > kMaxUpgradeAttempts).
inline constexpr std::size_t kMaxUpgradeAttempts = 3;
inline constexpr unsigned long long kUpgradeBackoffBaseMs = 1000;
unsigned long long upgrade_backoff_ms(std::size_t attempt) noexcept;

// Re-reads only inputs whose cursor stamp changed, analyzes them, appends the
// result to the ledger and advances the cursor.  With nothing changed it
// returns an empty report carrying `NODATA:incremental:no-changes` and does no
// analysis work.  The cursor is rebuilt from the inputs supplied on this call,
// so entries for inputs that are no longer passed are pruned.  When any
// harness root changed, every root is re-read (the local root is the
// comparison reference and must not be dropped); when only a database changed,
// the local root is read as a reference but cross-root harness gaps are not
// re-minted.  An unreadable file input is retried every run and reported as
// NODATA.  When `stats` is non-null it receives the scan counters.
GapReport run_incremental(const GapInputs& inputs, GapLedger& ledger, GapCursor* cursor,
                          std::string* err, GapScanStats* stats = nullptr);

// Maps unpromoted UpgradeSelf gaps to invention seeds, ranked by severity
// (pending() order), capped at `max` (0 = unbounded).  ProjectOnly/Deferred
// gaps are not mapped.  The campaign kind is a documented keyword mapping:
//   Kernel        kernel scheduler lease wal fsm supervisor daemon dispatch
//   Memory        memory umem recall cache ring store context session
//   Verification  test verify proof oracle metrology receipt check canary
//   Discovery     discovery search ideation invent corpus graph index
//   Simulation    simulation model gan minimax tuning learning physics quantum
//   Architecture  architecture plan module adapter surface wiring control mcp
//   Audit         audit rights fortress privacy security quarantine license redact
//   Frontier      frontier tesseract braid substrate 12d hpc
// In that priority order, first match wins; the default is Architecture.
std::vector<invent::InventionSeed> to_invention_seeds(const GapLedger& ledger, size_t max);

} // namespace cyber::gaps
