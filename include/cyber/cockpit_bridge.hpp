#pragma once

/*
 * Cockpit <-> knowledge-graph bridge.
 *
 * The Avalonia cockpit can only display what some producer actually wrote
 * down.  This adapter reads the durable stores the harness already owns -
 * the workspace/KG ledger (symbols + edges), the MAG projection, the signed
 * mutation receipts, the context-epoch ledger and the agent-ingest ledger -
 * and renders ONE bounded, deterministic, secret-free JSON snapshot that the
 * GUI polls.  Nothing here invents graph data:
 *
 *   - every value comes from a store row or a computed count,
 *   - a store that is missing/unreadable/schema-less is a typed
 *     "NODATA:<reason>" in `CockpitSnapshot::nodata`, never a zero or a guess,
 *   - reads are read-only SQLite (never a write, checkpoint or vacuum),
 *   - node/edge/string counts are capped; truncation is explicit
 *     (`truncated == true` plus exact dropped counts),
 *   - every emitted string is secret-redacted and length-capped BEFORE it is
 *     hashed or serialized.
 *
 * The JSON is canonical: fixed field order, containers sorted, shortest
 * round-trip numbers.  `sha256` is the SHA-256 of the canonical payload with
 * the sha256 field itself omitted, so two runs over identical stores produce
 * byte-identical JSON and the same digest.
 */

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/event_fabric.hpp"

namespace cyber::bridge {

/* One KG node as the cockpit sees it.  `id` is the store identity (symbol
 * uid), `kind` the store kind and `label` the human-facing qname. */
struct KgNode {
    std::string id;
    std::string kind;
    std::string label;
    std::map<std::string, std::string> attrs;
};

/* One directed KG edge.  `weight` is the store confidence (0 when absent). */
struct KgEdge {
    std::string from;
    std::string to;
    std::string kind;
    double weight = 0.0;
};

/* Seal census over the persisted model-run ledger (every row whose task class
 * is a `pipeline.*` attempt). A cycle is one recorded run; sealed is a run whose
 * outcome is exactly "sealed"; refused is attempted - sealed and is keyed by the
 * recorded outcome in `per_reason`. seal_rate is sealed / attempted and is
 * exactly 0 when nothing was attempted. `truncated` counts reasons evicted by
 * the cap. `state` is "OK" or a typed NODATA reason. */
struct SealCensusView {
    std::string state = "NODATA:seal:not-read";
    double      seal_rate = 0.0;
    uint64_t    cycles = 0; /* attempted */
    uint64_t    sealed = 0;
    uint64_t    refused = 0;
    uint64_t    truncated = 0;
    std::map<std::string, uint64_t> per_reason;
};

/* MAP-Elites archive summary: one hypothesis per occupied cell, the winner is
 * the highest-fitness cell (ties broken by cell key ascending). */
struct DiscoveryView {
    std::string state = "NODATA:discovery:not-read";
    uint64_t    hypotheses = 0;
    uint64_t    cells = 0;
    std::string winner = "NODATA:no-winner";
    double      winner_fitness = 0.0;
};

/* Goal prerequisite chain counts from the durable goal store. */
struct PrerequisiteView {
    std::string state = "NODATA:prerequisites:not-read";
    uint64_t    created = 0; /* goal rows that ARE a prerequisite of another */
    uint64_t    resumed = 0; /* prerequisites finished successfully */
    uint64_t    parked = 0;  /* goals parked waiting on a prerequisite/exhaustion */
};

/* One persisted synthesis/repair attempt (from the model-run ledger). The
 * ledger records the outcome and token usage; `recovered` is only set when the
 * recorded outcome names a recovery/failover, otherwise it is a typed NODATA. */
struct SynthesisAttemptView {
    std::string task_class;
    std::string provider;
    std::string model;
    std::string finish_reason; /* recorded outcome */
    uint32_t    tokens_in = 0;
    uint32_t    tokens_out = 0;
    std::string recovered = "NODATA:recovered-not-recorded";
    std::string outcome;
};

/* One effective tunable read from the persisted tunables document. */
struct TunableView {
    std::string name;
    std::string value;
    std::string source;
};

/* One provider entry and its lease state. */
struct ProviderView {
    std::string name;
    std::string kind;
    std::string state; /* available | disabled | expired | unavailable */
    int         priority = 0;
};

/* Deterministic provider selection over config/providers.toml. */
struct ProviderSelectionView {
    std::string state = "NODATA:providers:not-read";
    std::string selected = "NODATA:no-provider-available";
    std::string reason = "NODATA:selection-not-run";
    std::string skipped;
    std::vector<std::string> failover; /* highest priority first */
    std::vector<ProviderView> providers;
};

struct CockpitSnapshot {
    std::vector<KgNode> nodes;
    std::vector<KgEdge> edges;
    std::map<std::string, std::string> mag;
    std::vector<std::string> receipts;
    std::map<std::string, uint64_t> context_budget;
    std::map<std::string, uint64_t> ingest;
    std::string sha256;
    bool truncated = false;

    /* Appended fields (never renumber the block above). */
    /* Typed absences: "NODATA:<area>:<reason>", sorted, de-duplicated. */
    std::vector<std::string> nodata;
    /* Exact counts dropped by a cap, e.g. {"nodes": 12, "edges": 0}. */
    std::map<std::string, uint64_t> dropped;

    /* Appended fields, never renumbered. */
    SealCensusView                   seal;
    DiscoveryView                    discovery;
    PrerequisiteView                 prerequisites;
    std::map<std::string, uint64_t>   goals;   /* state -> count */
    std::map<std::string, uint64_t>   plans;   /* architecture level -> distinct owning plans */
    std::vector<SynthesisAttemptView> synthesis; /* newest first, bounded */
    std::vector<TunableView>          tunables;  /* sorted by name, bounded */
    ProviderSelectionView            providers;
};

/* Where the snapshot is read from.  An empty path means "not configured" and
 * yields a typed NODATA for that area.  Every path is opened READ-ONLY. */
struct SnapshotSource {
    /* Workspace/KG ledger (workspace index schema: repos/files/symbols/edges). */
    std::string kg_db;
    /* MAG source; defaults to kg_db when empty. */
    std::string mag_db;
    /* Control ledger holding mutation_receipts / net_call_receipts and the
     * MAP-Elites discovery archive. */
    std::string receipts_db;
    /* Context epoch ledger (epochs/meta). */
    std::string context_epoch_db;
    /* Agent-ingest ledger (records/projects). */
    std::string ingest_db;
    /* Durable goal store (goals table: state, parked, prerequisite columns). */
    std::string goals_db;
    /* Model-run ledger (model_runs: seal census + synthesis attempts). */
    std::string model_runs_db;
    /* Persisted tunables TSV (cyber-tunables<tab>1 header). */
    std::string tunables_tsv;
    /* Provider registry TOML (config/providers.toml). */
    std::string providers_toml;
    /* Optional architecture root filter for the MAG projection. */
    std::string architecture_root;

    uint32_t max_nodes          = 2000;
    uint32_t max_edges          = 8000;
    uint32_t max_string         = 256;   /* per emitted string, bytes */
    uint32_t max_receipts       = 64;
    uint32_t max_mag_entries    = 64;
    uint32_t max_ingest_entries = 64;
    uint32_t max_synthesis_attempts = 16;
    uint32_t max_tunables       = 128;
    uint32_t max_providers      = 32;
    uint32_t max_seal_reasons   = 64;
};

/* Reads every configured store into `out`.
 *
 * Returns true when at least one store was readable (partial reads are still a
 * success; the gaps are typed in `out->nodata`).  Returns false when nothing
 * could be read, in which case `*err` is the typed summary and `out` still
 * carries the per-area NODATA entries.  Never throws; a missing sqlite
 * runtime is `NODATA:sqlite:unavailable`. */
bool read_snapshot(const SnapshotSource& src, CockpitSnapshot* out, std::string* err);

/* Canonical JSON (fixed field order, sorted containers).  An empty sha256 is
 * serialized as the typed "NODATA:sha-not-computed". */
std::string to_json(const CockpitSnapshot& snap);

/* Writes `snap` to `path` atomically: a sibling temp file is written and
 * fsync'd, then renamed over `path`.  Parent directories are created.  Returns
 * false and sets `*err` on any I/O failure; the previous file is untouched. */
bool write_snapshot_atomic(const CockpitSnapshot& snap, const std::string& path,
                           std::string* err);

/* Resolves the harness's default durable stores under `repo_root`
 * (build/workspace-*.db, build/cyberd_control.db, .cyber/goals.db,
 * .cyber/model_runs.db, .cyber/tunables.tsv, .cyber/memory/agent_memory.db,
 * config/providers.toml), reads the snapshot and writes it atomically to
 * `out_path`.
 *
 * A missing store is never fatal: it becomes a typed NODATA in the written
 * document. Returns true when the snapshot was written; false only when the
 * write failed (err names the reason). When no store at all was readable the
 * document is still written and err carries the typed read reason. */
bool write_snapshot_with_defaults(const std::string& repo_root,
                                  const std::string& out_path,
                                  std::string* err);

/* Active CLI overrides for the periodic snapshot producer.  An empty field
 * keeps the value resolved from `repo_root`; a non-empty field replaces it.
 * `kg_db` also feeds MAG unless `mag_db` is set. */
struct SnapshotOverrides {
    std::string kg_db;
    std::string mag_db;
    std::string receipts_db;
    std::string context_epoch_db;
    std::string ingest_db;
    std::string goals_db;
    std::string model_runs_db;
    std::string tunables_tsv;
    std::string providers_toml;
    std::string architecture_root;
    std::string telemetry_ring;
};

/* Parse the daemon/CLI store flags into overrides.  Recognised: --db,
 * --workspace-db, --mag-db, --meta-store, --architecture-root and the
 * long-form per-store flags. Both "--flag value" and "--flag=value" work;
 * unknown arguments are ignored. */
SnapshotOverrides snapshot_overrides_from_args(int argc, const char* const* argv);

/* ---------------------------------------------------------------------------
 * U35 SPMC broadcast telemetry (Plan 31 C09 / §9 item 1, REQ-31-53).
 *
 * cyberd is the sole producer of a CyberSpmcBroadcastRing in the sibling
 * region "<--shm>.fabric" beside the legacy single-consumer SPSC ring.  Every
 * cockpit/MCP/CLI client attaches an INDEPENDENT cursor on the same frames, so
 * one client can never steal another's frames (the SPSC ring's failure mode).
 * ------------------------------------------------------------------------- */

/* The broadcast fabric that sits beside the SPSC ring: `<ring_path>.fabric`. */
std::string fabric_path_for_ring(const std::string& spsc_ring_path);

/* One independent read-only consumer cursor on the U35 broadcast fabric.
 *
 * Attach maps the region read-write (the cursor is consumer-owned state),
 * claims a free cursor carrying `kind`, and leaves it at head.  seek_recent()
 * then rewinds ONLY this consumer's own tail to the oldest intact generation,
 * so a late-attaching snapshot reader can observe recent history; the
 * producer's head and every sibling cursor are never written.
 *
 * A stalled instance never blocks the producer or a sibling: it only
 * accumulates its own counted dropped_overruns.  Attach failure is a typed
 * reason in *err, never a fabricated frame. */
class FabricConsumer {
  public:
    FabricConsumer() noexcept = default;
    ~FabricConsumer();
    FabricConsumer(const FabricConsumer&) = delete;
    FabricConsumer& operator=(const FabricConsumer&) = delete;
    FabricConsumer(FabricConsumer&& other) noexcept;
    FabricConsumer& operator=(FabricConsumer&& other) noexcept;

    /* `fabric_path` is the fabric region itself (see fabric_path_for_ring). */
    bool attach(const std::string& fabric_path, ipc::FabricClientKind kind,
                std::string* err);
    void detach() noexcept;
    bool attached() const noexcept { return ring_ != nullptr && cid_ >= 0; }

    /* Moves this cursor (never head, never a sibling) to the oldest generation
     * still intact in the ring. */
    void seek_recent() noexcept;

    /* Copies the next pending frame.  False when none is pending. */
    bool poll(ipc::FabricFrame64* out) noexcept;

    /* Polls at most `max_frames` frames, keeping the newest in *latest.
     * Returns the number of frames received; dropped overruns are counted by
     * the ring.  Bounded: never spins forever behind a live producer. */
    uint64_t drain(ipc::FabricFrame64* latest, uint64_t max_frames) noexcept;

    int      id() const noexcept { return cid_; }
    uint32_t client_kind() const noexcept;
    uint64_t head_seq() const noexcept;
    uint64_t tail() const noexcept;
    uint64_t dropped() const noexcept;
    const std::string& path() const noexcept { return path_; }

  private:
    ipc::CyberSpmcBroadcastRing* ring_ = nullptr;
    void*                        addr_ = nullptr;
    std::size_t                  bytes_ = 0;
    int                          cid_ = -1;
    std::string                  path_;
};

/* The newest frame observed by one short-lived Avalonia (client_kind=1)
 * consumer, plus this consumer's exact counters.  `state` is "LIVE" or a typed
 * "NODATA:fabric:<reason>"; `latest` is only meaningful when latest_valid. */
struct FabricTelemetryView {
    std::string        state = "NODATA:fabric:not-read";
    std::string        path;
    uint32_t           client_kind = 0;
    uint64_t           head_seq = 0;
    uint64_t           consumer_tail = 0;
    uint64_t           frames_received = 0;
    uint64_t           dropped_overruns = 0;
    bool               latest_valid = false;
    ipc::FabricFrame64 latest{};
};

/* Attaches as `kind`, drains the recent broadcast history and returns the
 * newest frame.  Never blocks the producer or a sibling consumer. */
FabricTelemetryView read_fabric_telemetry(const std::string& fabric_path,
                                          ipc::FabricClientKind kind);

/* Same as above, but the non-empty override fields replace the defaults.
 * The SQLite stores are still opened READ-ONLY. */
bool write_snapshot_with_defaults(const std::string& repo_root,
                                  const std::string& out_path,
                                  const SnapshotOverrides& overrides,
                                  std::string* err);

} // namespace cyber::bridge
