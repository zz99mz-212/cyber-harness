#pragma once

/*
 * Engineering pool (cyber::control)
 * =================================
 *
 * One bounded worker pool for engineering tasks, shared by the Conductor DAG
 * and the 7-phase R&D pipeline. The pool is itself a DAG: a task may depend on
 * tasks submitted earlier, and it only runs when every dependency has
 * Succeeded. A dependency that fails skips its dependents with
 * "NODATA:upstream-failed:<id>", and a cycle or unknown dependency is a typed
 * deadlock, never a hang.
 *
 * Code-graph context: before a task runs, the pool asks an injected
 * CodeGraphProvider for a bounded view of the target (resolved symbols and
 * edges from the MAG / workspace index). The view's digest is recorded in the
 * outcome, so "I looked at the graph" is a receipt, not a claim. With no
 * provider the digest is "NODATA:no-code-graph".
 *
 * Honest limits:
 *   - A running task is not preempted. cancel() affects queued tasks only.
 *   - wait() is the only synchronization: a task's captured result is visible
 *     after wait() returns (the pool's mutex orders it).
 *   - The receipt is deterministic over completed outcomes (sorted by id) and
 *     excludes wall-clock durations.
 *   - The pool has its own concurrency (worker count), independent of the
 *     DAG's max_parallel and of the pipeline's phase loop.
 */

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace cyber::control {

/* Bounded code-graph view handed to one task. */
struct EngineeringContext {
    std::string              target_file;
    std::string              target_symbol;
    std::vector<std::string> symbols; /* resolved graph nodes, bounded */
    std::vector<std::string> edges;   /* "from -kind-> to", bounded */
    std::string              digest;  /* sha256 of the canonical view, or a typed NODATA */
};

struct EngineeringTask {
    std::string              id;            /* generated when empty */
    std::string              kind;          /* pipeline | act | audit | ... */
    std::string              target_file;
    std::string              target_symbol;
    std::string              prompt;        /* bounded instruction */
    std::vector<std::string> depends_on;    /* ids submitted earlier */
    /* The work. Returns 0 on success; a non-zero code is recorded verbatim. */
    std::function<int(const EngineeringContext&)> run;
};

struct EngineeringOutcome {
    std::string              id;
    std::string              kind;
    std::string              state;   /* Succeeded | Failed | Skipped | Cancelled */
    std::string              nodata;  /* typed reason when not Succeeded */
    int                      exit_code = 0;
    std::string              receipt_sha;
    std::string              context_digest;
    std::vector<std::string> artifacts;
};

/* Queries the code graph for one task's target. Must be read-only and safe to
 * call from several worker threads at once (the MAG is immutable during a
 * cycle). */
using CodeGraphProvider = std::function<EngineeringContext(const EngineeringTask&)>;

class EngineeringPool {
public:
    explicit EngineeringPool(std::size_t workers = 2);
    ~EngineeringPool();

    EngineeringPool(const EngineeringPool&)            = delete;
    EngineeringPool& operator=(const EngineeringPool&) = delete;

    std::size_t capacity() const noexcept;

    void set_code_graph(CodeGraphProvider provider);

    /* Queues a task and returns its id (empty when the pool is stopped or the
     * task has no runnable body). Dependencies must name tasks submitted
     * earlier; an unknown one is a typed failure when the task is admitted. */
    std::string submit(EngineeringTask task);

    /* Waits for one task's outcome. timeout_ns 0 waits forever. Returns false
     * on timeout (out is then a typed NODATA). */
    bool wait(const std::string& id, EngineeringOutcome* out, uint64_t timeout_ns = 0);

    /* Non-blocking: removes and returns every finished outcome. */
    std::vector<EngineeringOutcome> drain();

    /* Cancels a queued task (running tasks are not preempted). */
    bool cancel(const std::string& id);

    std::size_t queued() const noexcept;
    std::size_t active() const noexcept;
    std::size_t completed() const noexcept;
    std::size_t max_parallel_observed() const noexcept;

    /* Canonical deterministic JSON over completed outcomes (sorted by id). */
    std::string receipt() const;

    /* Stops admission, cancels queued tasks, joins every worker. Idempotent. */
    void stop();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace cyber::control
