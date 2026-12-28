#pragma once

#include "cyber/model_lab.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace cyber::bus {
class SessionBus; /* absorb_into() stages its writes; see the private section */
}

/*
 * Universal Memory (umem) - the harness-wide knowledge base of solved units.
 *
 * One store, many projects.  `project` is a field on every unit, never a
 * separate database: every project the harness works on shares one store -
 * all of them read and write the same SQLite file.  A unit is identified by a
 * content SHA over the *semantic* preimage
 *
 *     id = SHA256("umem-v1\n" || f("problem", norm(problem)) ||
 *                               f("approach", norm(approach)))
 *
 * where norm() lowercases and collapses whitespace.  Timestamps and the reuse
 * counter are deliberately excluded from the id, so the same solved unit
 * always hashes to the same id on every project and every host.  remember()
 * dedupes on that id: a duplicate returns the existing id and never inserts a
 * second row.
 *
 * State machine
 * -------------
 *   Candidate --promote(evidence!="")--> Verified
 *   any current --supersede(by)--> Superseded (superseded_by = by)
 *   any current --quarantine(reason)--> Quarantined
 *
 * Quarantined units are rights-default-deny: they are never recalled, never
 * exported and never counted as current.  Superseded units are excluded from
 * recall by default and may be included explicitly, but a caller asking for
 * "current" never receives one.
 *
 * Recall scoring (integer, deterministic)
 * ---------------------------------------
 *   q          = distinct alphanumeric tokens of the query (lowercased)
 *   hay(unit)  = tokens(problem) U tokens(approach)
 *   tags(unit) = tokens of every tag
 *   overlap    = |q intersect hay(unit)|
 *   tag_match  = |q intersect tags(unit)|
 *   state_w    = Verified ? 2 : (Candidate ? 0 : -2)   // Superseded only
 *   score      = 3*overlap + 2*tag_match + state_w
 *
 * When the query has tokens, only units with overlap + tag_match > 0 are
 * recalled.  Ordering is score descending, then id ascending.  An empty query
 * recalls every eligible unit ordered by state weight then id.
 */

namespace cyber::umem {

enum class UnitState { Candidate = 0, Verified = 1, Superseded = 2, Quarantined = 3, Count = 4 };

/* Which candidate path the last recall() took.  This is the typed status of
 * the index: Indexed is the FTS5/HNSW fast path; the Linear* values are the
 * honest degradations (the exact full-table scan) with their reason.  A
 * caller that sees a Linear* value knows the answer is exact but unindexed -
 * never that it is partial. */
enum class RecallPath {
    Unknown = 0,
    Indexed = 1,
    LinearForced = 2,        /* CYBER_UMEM_RECALL_MODE=linear (differential) */
    LinearFtsUnavailable = 3, /* libsqlite3 has no FTS5, or the index is unusable */
    LinearFtsError = 4,      /* the FTS5 query failed; scan used instead */
};

/* Stable lowercase name for tables and markdown exports. */
const char* to_string(UnitState state) noexcept;

struct SolvedUnit {
    std::string id; /* content sha: semantic identity (see above) */
    std::string project;
    std::string problem;
    std::string approach;
    std::string evidence;
    std::string result;
    std::vector<std::string> tags;
    UnitState state = UnitState::Candidate;
    std::string superseded_by;
    uint64_t created_ns = 0;
    uint64_t reuse_count = 0;
    std::string sha256; /* row content hash, timestamps/reuse excluded */
};

/* One conductor/pipeline cycle as reported to the durable stores.  Shared by
 * MemorySink and the session-bus BusSink so both describe a cycle the same
 * way.  A sealed cycle carries its receipt sha; a refused one carries the
 * typed refusal reason. */
struct CycleRecord {
    std::string session;     /* publishing session (used by the bus) */
    std::string project;
    std::string target;
    bool sealed = false;
    std::string reason;      /* refusal reason when !sealed */
    std::string receipt_sha; /* sealed receipt digest */
    uint64_t created_ns = 0;
};

/* One research artifact as reported to the durable stores. */
struct ResearchRecord {
    std::string session;
    std::string project;
    std::string question_id;
    std::string question_text;   /* human text; ids are the fallback */
    std::string hypothesis_id;
    std::string hypothesis_title;
    std::string method;
    std::string evidence;
    std::string result;
    std::string verdict; /* SUPPORTED | REFUTED | INCONCLUSIVE */
    std::string sha256;  /* artifact receipt digest */
    bool shared = true;
};

/* What a MemorySink write produced. */
struct MemoryWrite {
    std::string id;            /* semantic unit id (empty on failure) */
    bool verified = false;     /* the unit is Verified after the write */
};

class UniversalMemory {
public:
    UniversalMemory();
    ~UniversalMemory();
    UniversalMemory(const UniversalMemory&) = delete;
    UniversalMemory& operator=(const UniversalMemory&) = delete;
    UniversalMemory(UniversalMemory&&) noexcept;
    UniversalMemory& operator=(UniversalMemory&&) noexcept;

    /* Opens (creating if needed) the shared store at `path`. */
    bool open(const std::string& path, std::string& err);
    void close();
    bool is_open() const;

    /* Stores `unit` and returns its id.  A unit with the same normalized
     * problem+approach already present returns the existing id unchanged:
     * there is exactly one row per semantic unit, across all projects.
     * `unit.created_ns` is honoured when non-zero, otherwise stamped;
     * `unit.reuse_count` is reset to zero for a new row.  A Verified input
     * state without evidence is demoted to Candidate; Superseded and
     * Quarantined inputs are stored as Candidate (use the transitions). */
    std::string remember(const SolvedUnit& unit, std::string& err);

    /* Candidate -> Verified.  Requires non-empty evidence.  Idempotent when
     * the unit is already Verified with the same evidence. */
    bool promote(const std::string& id, const std::string& evidence, std::string& err);

    /* Marks `id` Superseded in favour of `by_id`.  Both must exist. */
    bool supersede(const std::string& id, const std::string& by_id, std::string& err);

    /* Marks `id` Quarantined.  `reason` is retained in the store for audit,
     * but the unit is never returned by recall and never exported. */
    bool quarantine(const std::string& id, const std::string& reason, std::string& err);

    /* Lexical recall; see the scoring formula above.  k == 0 returns none.
     * include_superseded also considers Superseded rows (Quarantined rows are
     * never returned). */
    std::vector<SolvedUnit> recall(const std::string& problem_query, std::size_t k,
                                   bool include_superseded = false) const;

    /* Candidate path used by the most recent recall() on this handle. */
    RecallPath last_recall_path() const noexcept;

    /* Episodic-retrieval backend policy (Plan 13 §5/§6).
     *
     * recall() uses the IVF/HNSW-like matched control as its ANN prefilter;
     * SDM is retired.  The request is resolved through
     * cyber::modellab::plan13_select_memory_backend(): a retired mechanism is
     * never selected, and forcing one returns the typed RED cut-wire with
     * `selected` left None (no advantage claim).  While the record is RED the
     * ANN prefilter is not run at all - recall stays exact through the lexical
     * leg / full scan, so the cut-wire removes the mechanism without changing
     * the answer.  Default: IVF/HNSW, so existing behaviour is unchanged. */
    cyber::modellab::Plan13MemorySelection set_episodic_backend(
        cyber::modellab::Plan13MemoryBackend requested,
        bool force_frontier = false);
    cyber::modellab::Plan13MemorySelection episodic_backend() const;

    /* Increments reuse_count.  Returns false when the id does not exist. */
    bool touch(const std::string& id);

    /* Rows in `state`.  UnitState::Count returns the total row count. */
    std::size_t count(UnitState state) const;

    /* All rows grouped by project, ordered by project name. */
    std::map<std::string, std::size_t> per_project() const;

    /* Writes an ordered markdown report for one project, or every project
     * when `project_or_all` is empty / "all" / "*".  Only current units
     * (Candidate, Verified) are exported; Superseded and Quarantined rows are
     * redacted, and Candidate evidence is redacted as unverified. */
    bool export_markdown(const std::string& project_or_all, const std::string& path,
                         std::string& err) const;

private:
    friend class cyber::bus::SessionBus;

    /* Absorption staging, used only by SessionBus::absorb_into().  begin opens
     * a SAVEPOINT on this handle, commit releases it and rollback undoes every
     * remember() made since begin (rows and their FTS postings together).  A
     * failed absorb therefore leaves the store exactly as it found it.  Not
     * nestable: one staged batch per handle at a time. */
    bool stage_begin(std::string& err);
    bool stage_commit(std::string& err);
    void stage_rollback() noexcept;

    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/*
 * MemorySink - the production caller of UniversalMemory::remember().
 *
 * It turns a conductor cycle outcome or a research artifact into one solved
 * unit, so the store is never empty by construction:
 *
 *   sealed cycle    -> Verified unit whose evidence carries the receipt sha
 *   refused cycle   -> Candidate unit whose result/evidence carry the reason
 *   research artifact -> Candidate unit tagged with its verdict, promoted to
 *                        Verified only for a SUPPORTED verdict with a
 *                        receipt sha
 *
 * Every unit is tagged project:<p> and, when requested, shared.  Recall has no
 * project filter, so a unit written while working on project A is recalled
 * while working on project B from the same store.
 *
 * Writes dedupe: recording the same cycle or artifact twice returns the same
 * unit id and inserts nothing.
 */
class MemorySink {
public:
    explicit MemorySink(UniversalMemory& memory) noexcept;

    bool is_ready() const noexcept;

    /* Records one cycle.  A sealed cycle without a receipt sha is kept
     * Candidate (no claim without a receipt), never Verified. */
    MemoryWrite record_cycle(const CycleRecord& cycle, std::string& err);

    /* Records one research artifact with its verdict. */
    MemoryWrite record_artifact(const ResearchRecord& artifact, std::string& err);

    /* Cross-project recall through the sink's store. */
    std::vector<SolvedUnit> recall(const std::string& query, std::size_t k) const;

private:
    UniversalMemory* memory_ = nullptr;
};

} // namespace cyber::umem
