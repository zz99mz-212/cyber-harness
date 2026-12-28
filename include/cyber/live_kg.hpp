#pragma once

// Compile-time poison check for CW_REGEX_IN_KG
#if defined(_GLIBCXX_REGEX) || defined(_LIBCPP_REGEX) || defined(_REGEX_) || defined(_REGEX_H)
#error "CW_REGEX_IN_KG VIOLATION: regular expression headers are strictly forbidden in cyber/live_kg"
#endif

#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"
#include "cyber/fortress.hpp"
#include "cyber/kg.hpp"
#include "cyber/storage.hpp"
#include "cyber/hpc_kg.hpp"
#include "cyber/minimax_gan.hpp"
#include "cyber/tesseract.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <deque>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace cyber::kg {

/* ============================================================================
 * 1. Live Dynamic inotify KG Watcher (SemanticLatticeDaemon) & LiveKgRegistry
 * ========================================================================== */

/* Why a sync stopped short of a complete index.  The token is stable and is
 * surfaced verbatim by cyber-mcp as NODATA:lattice-not-indexed:<token>, so the
 * exact cut is visible to the caller instead of only on stderr. */
enum class LiveDeltaStatus : uint8_t {
    Ok = 0,
    ScanFileBound,      // per-file byte cap (CYBER_LATTICE_MAX_FILE_MIB)
    ScanByteBound,      // total scan byte cap (CYBER_LATTICE_MAX_SCAN_MIB)
    ScanFileCountBound, // metadata walk file-count cap (CYBER_LATTICE_MAX_SCAN_FILES)
    ReplayMemoryBound,  // journal replay / startup RSS bound (CYBER_LATTICE_REPLAY_MAX_MIB)
    Cancelled,          // stop()/request_cancel() cut the sync
    RefusedMemory,      // in-sync memory refusal
};

/* Stable token for a status: "ok", "scan-file-bound", "scan-byte-bound",
 * "scan-file-count-bound", "replay-memory-bound", "cancelled",
 * "refused-memory". */
const char* live_delta_status_token(LiveDeltaStatus status) noexcept;

struct LiveDeltaStats {
    uint64_t graph_epoch         = 0;
    size_t   files_added         = 0;
    size_t   files_modified      = 0;
    size_t   files_deleted       = 0;
    size_t   nodes_ingested      = 0;
    size_t   nodes_tombstoned    = 0;
    size_t   gnn_rescored_nodes  = 0;
    double   elapsed_us          = 0.0;
    /* Typed outcome. Defaults keep every existing consumer source-compatible:
     * a struct that only read the counters above still sees Ok. */
    LiveDeltaStatus status      = LiveDeltaStatus::Ok;
    std::string     reason;     // == live_delta_status_token(status), empty when Ok
    std::string     detail;     // counts for the cut, never a secret
    /* Incremental inotify registration progress. The recursive watch walk is
     * spread over syncs in bounded batches, so a sync can complete its index
     * while more directories still await a watch. watch_status is a typed
     * token: "watch-complete" (all discovered dirs watched), "watch-batch-bound"
     * (the per-sync batch was hit; the next sync resumes), "watch-add-failed"
     * (inotify refused a watch) or "watch-no-inotify". Never a silent partial. */
    size_t          watch_dirs    = 0;   // directories currently watched
    size_t          watch_pending = 0;   // directories queued for a watch
    size_t          watch_failed  = 0;   // inotify_add_watch refusals
    std::string     watch_status;       // typed token above
    bool completed() const noexcept { return status == LiveDeltaStatus::Ok; }
};

struct LiveLodPoint {
    uint32_t node_id    = 0;
    float    x          = 0.0f;
    float    y          = 0.0f;
    float    z          = 0.0f;
    float    risk_score = 0.0f;
    int32_t  p_seal_q16 = 0;
};

class SemanticLatticeDaemon {
public:
    explicit SemanticLatticeDaemon(std::string repo_root,
                                   std::string repo_id = "live",
                                   std::string pcsr_path = "");
    ~SemanticLatticeDaemon();

    SemanticLatticeDaemon(const SemanticLatticeDaemon&) = delete;
    SemanticLatticeDaemon& operator=(const SemanticLatticeDaemon&) = delete;

    // Initial full scan + start background Linux inotify watcher thread
    bool start();
    void stop();
    /* Cooperative cancel for an in-flight sync_delta (stop() issues one).
     * A sync that observes it returns LiveDeltaStatus::Cancelled and publishes
     * no partial epoch.  The request is one-shot: the next sync proceeds. */
    void request_cancel() noexcept { cancel_requested_.store(true, std::memory_order_release); }
    bool is_running() const noexcept { return running_.load(std::memory_order_acquire); }

    // Synchronous SHA-256 content-hash delta detection + AstIngestor + HyperKG + PcsrGraph + MetaGNN
    // in_place_head: apply the Tesseract delta to the current head instead of
    // publishing a new generation. Only for the startup sync (no readers yet);
    // it keeps the startup RSS peak to one head instead of two.
    LiveDeltaStats sync_delta(bool in_place_head = false);

    // Block until graph_epoch >= target_epoch or timeout_ms elapses
    bool wait_for_epoch(uint64_t target_epoch, uint32_t timeout_ms = 2000) const;

    // Thread-safe accessors
    uint64_t           graph_epoch() const noexcept { return graph_epoch_.load(std::memory_order_acquire); }
    const std::string& repo_root() const noexcept { return repo_root_; }
    const std::string& repo_id() const noexcept { return repo_id_; }
    size_t             watch_count() const;
    size_t             tracked_file_count() const;
    size_t             live_node_count() const;
    size_t             stale_node_count() const;

    // Read-locked snapshots for ABI / daemon / MCP consumers
    BlastRadiusResult             blast_radius_avx2(uint32_t root_id, uint32_t max_hops = 3) const;
    std::vector<LiveLodPoint>     project_lod_avx2() const;
    cognitive::MetaGnnOutput      latest_gnn_output() const;
    std::optional<uint32_t>       find_by_qname(std::string_view qname) const;
    std::optional<uint32_t>       find_by_cid(std::string_view cid) const;
    double                        risk_score_for(uint32_t node_id) const;
    void                          raise_risk_score(uint32_t node_id, double severity_score);

    // Live Tesseract Universe Root, Deep Symbol Graph, HPC Audit & Minimax GAN
    const tesseract::TesseractUniverseRoot& tesseract_root() const noexcept { return tesseract_root_; }
    tesseract::TesseractUniverseRoot&       tesseract_root() noexcept { return tesseract_root_; }
    const hpc::DeepSymbolGraph&             deep_symbol_graph() const noexcept { return deep_symbol_graph_; }
    hpc::HpcGnnReport                       run_live_hpc_audit(const std::string& optional_binary_path = "");
    minimax::MinimaxGanReport               run_live_minimax_gan(uint32_t rounds = 6);
    tesseract::ProjectedView                project_live_view(uint32_t target_dim, uint32_t max_entities) const;

    // Scoped access to underlying HyperKG for bus / synthesizer / cognitive consumers
    template <typename Fn>
    auto with_read_lock(Fn&& fn) const {
        std::shared_lock<std::shared_mutex> lk(mu_);
        return fn(kg_, gnn_output_, risk_scores_);
    }

    template <typename Fn>
    auto with_write_lock(Fn&& fn) {
        std::unique_lock<std::shared_mutex> lk(mu_);
        auto res = fn(kg_, gnn_output_, risk_scores_);
        return res;
    }

    // Build deterministic CsrGraphView and 16-dim Q16 features from a HyperKG snapshot
    static void build_gnn_inputs(const HyperKG& kg,
                                 const std::unordered_map<uint32_t, double>& risk_scores,
                                 cognitive::CsrGraphView& out_csr,
                                 std::vector<std::array<int32_t, cognitive::kLatentDim>>& out_feats);

private:
    bool init_inotify_watches_locked();
    void add_watch_recursive_locked(const std::string& dir_path, bool recursive = true);
    /* Registers at most max_dirs queued directories and queues their
     * unregistered children. Returns the number registered this call. */
    size_t add_watch_batch_locked(size_t max_dirs);
    void watcher_loop();
    void drain_inotify_events(bool& saw_events);
    void refresh_pcsr_locked();
    size_t rescore_gnn_locked();
    static bool should_skip_dir(std::string_view dir_name) noexcept;
    static bool is_supported_source_file(std::string_view path) noexcept;
    static bool is_cpp_family_file(std::string_view path) noexcept;

    std::string repo_root_;
    std::string repo_id_;
    std::string pcsr_path_;

    int inotify_fd_ = -1;
    std::unordered_map<int, std::string> wd_to_dir_;
    std::unordered_map<std::string, int> dir_to_wd_;

    mutable std::shared_mutex mu_;
    AstIngestor              ingestor_;
    mutable HyperKG          kg_;
    storage::PcsrGraph       pcsr_;
    cognitive::MetaGNN       gnn_;
    cognitive::MetaGnnOutput gnn_output_;

    std::unordered_map<std::string, std::string>           file_hashes_; // rel_path -> sha256
    std::unordered_map<std::string, std::vector<uint32_t>> file_nodes_;  // rel_path -> live node_ids
    /* (mtime_ticks, size) per rel_path. A full-repo sync re-read and
     * re-hashed every source file each second; an unchanged stamp now skips
     * the read. Content is still SHA-256 verified whenever the stamp moves. */
    std::unordered_map<std::string, std::pair<uint64_t, uint64_t>> file_stamps_;
    std::unordered_map<uint32_t, double>                   risk_scores_; // node_id -> monotonic risk [0, 1]

    tesseract::TesseractUniverseRoot tesseract_root_;
    hpc::DeepSymbolGraphIngestor     deep_ingestor_;
    hpc::DeepSymbolGraph             deep_symbol_graph_;
    hpc::HpcMetaGnnScorer            hpc_scorer_;
    hpc::HpcGnnReport                latest_hpc_report_;
    minimax::MinimaxGanEngine        minimax_engine_;
    minimax::MinimaxGanReport        latest_minimax_report_;
    std::unordered_map<std::string, std::vector<tesseract::EntityId>> file_tesseract_ids_;

    std::atomic<uint64_t> graph_epoch_{0};
    std::atomic<bool>     running_{false};
    std::atomic<bool>     cancel_requested_{false};
    /* One sync owns the scan/ingest/commit pipeline at a time. Without this,
     * the watcher thread can start a second full-repo sync while the first is
     * still scanning, and each scan retains its own file contents: the measured
     * first-sync peak doubled. A sync waits for the owner instead of running
     * concurrently; the wait is short and holds no lock. */
    std::atomic<bool>     sync_active_{false};
    /* Incremental watch registration. Lazy start registers only the root watch
     * in start(); the recursive walk is a BFS frontier drained in bounded
     * batches by each sync_delta, so the first sync is not blocked by the whole
     * walk and a later sync resumes exactly where it stopped. Guarded by mu_. */
    bool                  watch_walk_pending_ = false;
    std::deque<std::string> watch_walk_queue_;
    size_t                watch_add_failures_ = 0;
    std::thread           watcher_thread_;
};

/* Process-wide live KG registry for harness_abi, cyberd, and cyber-mcp */
class LiveKgRegistry {
public:
    static LiveKgRegistry& global();

    void register_daemon(std::string repo_id, SemanticLatticeDaemon* daemon, bool make_default = true);
    void unregister_daemon(std::string_view repo_id);

    SemanticLatticeDaemon*   get(std::string_view repo_id) const;
    SemanticLatticeDaemon*   default_daemon() const;
    std::vector<std::string> list_repos() const;

    std::optional<BlastRadiusResult> blast_radius_live(std::string_view repo_id,
                                                       uint32_t root_id,
                                                       uint32_t max_hops = 3) const;
    std::vector<LiveLodPoint>        project_lod_live(std::string_view repo_id) const;

private:
    LiveKgRegistry() = default;

    mutable std::shared_mutex mu_;
    std::unordered_map<std::string, SemanticLatticeDaemon*> daemons_;
    std::string default_repo_id_;
};

/* ============================================================================
 * 2. KGDefectVisibilityBus (Fortress findings -> sabotage_alert + V37 guard)
 * ========================================================================== */

struct DefectVisibilityReceipt {
    uint32_t    alert_node_id  = UINT32_MAX;
    uint32_t    target_node_id = UINT32_MAX;
    bool        edge_added     = false;
    double      previous_risk  = 0.0;
    double      new_risk       = 0.0;
    std::string alert_cid;
};

class KGDefectVisibilityBus {
public:
    KGDefectVisibilityBus() = default;

    static double severity_for_finding(const fortress::Finding& finding) noexcept;

    // Injects sabotage_alert node, adds defect_visibility/blocks_patch edge,
    // and enforces monotonic risk_score = max(existing, severity_score) (anti-V37 zero-clamping)
    DefectVisibilityReceipt publish_finding(HyperKG& kg,
                                            std::unordered_map<uint32_t, double>& risk_scores,
                                            const fortress::Finding& finding,
                                            std::string_view target_hint,
                                            std::string_view file_path = "") const;

    std::vector<DefectVisibilityReceipt> publish_scan_report(HyperKG& kg,
                                                             std::unordered_map<uint32_t, double>& risk_scores,
                                                             const fortress::ScanReport& report,
                                                             std::string_view target_hint,
                                                             std::string_view file_path = "") const;

    // Convenience overload operating directly on a live SemanticLatticeDaemon
    DefectVisibilityReceipt publish_finding(SemanticLatticeDaemon& daemon,
                                            const fortress::Finding& finding,
                                            std::string_view target_hint,
                                            std::string_view file_path = "") const;
};

/* ============================================================================
 * 3. RelationshipSynthesizer (SimHash64 + 16-band LSH + Q16 Cosine Affinity)
 * ========================================================================== */

struct ProposedEdge {
    uint32_t src_id          = 0;
    uint32_t dst_id          = 0;
    uint32_t simhash_hamming = 0;
    int32_t  cosine_q16      = 0;
};

struct SynthesisReport {
    size_t                    nodes_indexed        = 0;
    size_t                    lsh_candidates_found = 0;
    size_t                    edges_emitted        = 0;
    std::vector<ProposedEdge> proposed_edges;
};

class RelationshipSynthesizer {
public:
    static constexpr int32_t  AFFINITY_FLOOR_Q16 = 49152; // 0.75 in Q16
    static constexpr uint32_t kNumLshBands       = 16;    // 16 x 4-bit bands over SimHash64

    RelationshipSynthesizer() = default;

    static uint64_t compute_simhash64(const KgNode& node) noexcept;
    static int32_t  cosine_affinity_q16(const std::array<int32_t, cognitive::kLatentDim>& a,
                                        const std::array<int32_t, cognitive::kLatentDim>& b) noexcept;

    // Synthesizes gnn_proposed_edge edges above AFFINITY_FLOOR_Q16 into HyperKG
    SynthesisReport synthesize(HyperKG& kg,
                               const std::vector<std::array<int32_t, cognitive::kLatentDim>>& embeddings,
                               int32_t affinity_floor_q16 = AFFINITY_FLOOR_Q16) const;
};

/* ============================================================================
 * 4. LspSessionPool (Stdio JSON-RPC 2.0 Content-Length Framed LSP Client)
 * ========================================================================== */

enum class LspStatus : uint8_t {
    Ok                      = 0,
    NoDataBinaryUnavailable = 1,
    TransportError          = 2,
    ProtocolError           = 3,
    Timeout                 = 4
};

struct LspResponse {
    LspStatus   status = LspStatus::NoDataBinaryUnavailable;
    std::string status_tag; // stable token, e.g. "OK" or "NODATA:lsp-binary-unavailable"
    std::string raw_json;
    std::string error_detail;
    /* Language-qualified typed reason:
     *   "OK"
     *   "NODATA:lsp-server-missing:<lang>"  the language's server binary is absent
     *   "NODATA:lsp-child-rss-cap"          the child crossed its RSS cap and was killed
     *   "NODATA:lsp-evicted"                the session was dropped by the LRU bound
     * `status_tag` keeps the legacy token for existing readers. */
    std::string typed_reason;
};

class LspSessionPool {
public:
    static constexpr std::string_view kNoDataBinaryUnavailable = "NODATA:lsp-binary-unavailable";
    static constexpr std::string_view kNoDataServerMissing      = "NODATA:lsp-server-missing:"; // + <lang>
    static constexpr std::string_view kNoDataChildRssCap        = "NODATA:lsp-child-rss-cap";
    static constexpr std::string_view kNoDataEvicted            = "NODATA:lsp-evicted";

    LspSessionPool() = default;
    ~LspSessionPool();

    LspSessionPool(const LspSessionPool&) = delete;
    LspSessionPool& operator=(const LspSessionPool&) = delete;

    /* Canonical language name ("cpp", "rust", ...) for a SourceLanguage. */
    static const char* language_name(SourceLanguage lang) noexcept;

    /* Canonical language-server executable for a language: clangd, csharp-ls,
     * pyright-langserver, rust-analyzer, typescript-language-server, gopls.
     * Empty for a language with no LSP server.  Every server-backed language
     * maps to its own server: there is no cpp-only collapse. */
    static const char* server_name(SourceLanguage lang) noexcept;

    // Override binary command for a language (useful for custom installations or stdio mock tests)
    void set_binary_override(SourceLanguage lang, std::string command, std::vector<std::string> args = {});

    // Pure JSON-RPC 2.0 Content-Length framing utilities
    static std::string encode_frame(std::string_view json_body);
    static bool        decode_frame(std::string& io_buffer, std::string& out_json_body);

    // Check if an executable exists on PATH (or absolute path)
    static std::optional<std::string> resolve_binary(std::string_view binary_name);

    // Session lifecycle & LSP RPCs
    LspResponse initialize(SourceLanguage lang, std::string_view root_uri, uint32_t timeout_ms = 1500);
    LspResponse document_symbol(SourceLanguage lang, std::string_view doc_uri, uint32_t timeout_ms = 1500);
    LspResponse references(SourceLanguage lang,
                           std::string_view doc_uri,
                           uint32_t line,
                           uint32_t character,
                           uint32_t timeout_ms = 1500);
    void        shutdown_all();

private:
    struct LspProcess {
        int      pid        = -1;
        int      stdin_fd   = -1;
        int      stdout_fd  = -1;
        int64_t  next_id    = 1;
        bool     initialized = false;
        std::string read_buffer;
        /* Polled per-child RSS cap in bytes (0 = no polled cap).  RLIMIT_AS
         * remains the kernel-enforced backstop. */
        uint64_t rss_cap_bytes = 0;
    };

    struct BinaryOverride {
        std::string              command;
        std::vector<std::string> args;
    };

    static std::string default_binary_for(SourceLanguage lang);
    static std::vector<std::string> default_args_for(SourceLanguage lang);

    LspResponse send_request_locked(LspProcess& proc,
                                    std::string_view method,
                                    std::string_view params_json,
                                    uint32_t timeout_ms);
    bool        send_notification_locked(LspProcess& proc,
                                         std::string_view method,
                                         std::string_view params_json);
    void        close_process_locked(LspProcess& proc);
    /* SIGKILL the child, close its descriptors and reap it.  Used when the
     * RSS cap is crossed: no polite "exit" write to a dead/hostile peer. */
    void        kill_and_close_locked(LspProcess& proc);

    mutable std::mutex mu_;
    std::unordered_map<uint8_t, BinaryOverride> overrides_;
    std::unordered_map<uint8_t, LspProcess>     sessions_;
};

} // namespace cyber::kg

namespace cyber::cognitive {

/* ============================================================================
 * 5. MultiHopCognitiveEngine (5-Hop, 6-Plane + Kahn DAG + MULTIHOP#v1 Folding)
 * ========================================================================== */

struct HopDagNode {
    uint32_t              id = 0;
    std::string           label;
    std::vector<uint32_t> deps;
    std::function<std::string(const std::unordered_map<uint32_t, std::string>&)> task;
};

struct HopDagResult {
    bool                                       ok = false;
    bool                                       has_cycle = false;
    std::vector<uint32_t>                      execution_order;
    std::unordered_map<uint32_t, std::string>  outputs;
};

struct MultiHopPlanes {
    // Plane 1: KG nodes visited up to 5 hops
    std::vector<uint32_t>                kg_nodes;
    // Plane 2: Relation families traversed
    std::array<uint32_t, kNumFamilies>   relation_family_counts{};
    // Plane 3: Crash antibodies attached to visited CIDs
    std::vector<kg::CrashAntibody>       crash_antibodies;
    // Plane 4: External / cross-language contract bridges
    std::vector<kg::ContractHyperedge>   external_bridges;
    // Plane 5: Counterfactual blast radius
    kg::BlastRadiusResult                blast_radius;
    // Plane 6: Certified algebraic proof pack
    std::vector<CertifiedProof>          proof_pack;
};

struct MultiHopResult {
    std::string    target_cid;
    uint32_t       max_hops      = 5;
    uint32_t       planes_active = 6;
    MultiHopPlanes planes;
    std::string    folded_context; // MULTIHOP#v1 wire representation
    uint32_t       token_budget  = 0;
    uint32_t       tokens_used   = 0;
    std::string    sha256_pin;
};

class MultiHopCognitiveEngine {
public:
    static constexpr uint32_t kDefaultMaxHops = 5;
    static constexpr uint32_t kNumPlanes      = 6;

    MultiHopCognitiveEngine() = default;

    // 5-hop, 6-plane retrieval + MULTIHOP#v1 budgeted context folding
    MultiHopResult retrieve(kg::HyperKG& kg,
                            std::string_view target_cid,
                            uint32_t token_budget = 256,
                            uint32_t max_hops = kDefaultMaxHops) const;

    // Kahn topological execution over a hop dependency DAG
    HopDagResult execute_hop_dag(const std::vector<HopDagNode>& dag) const;

    // Budgeted MULTIHOP#v1 wire serializer (non-CoT verified)
    static std::string fold_context_multihop_v1(const kg::HyperKG& kg,
                                                const MultiHopResult& result,
                                                uint32_t token_budget,
                                                uint32_t& out_tokens_used);

private:
    RelationAlgebra139 algebra_;
};

/* ============================================================================
 * 6. BivectorHolonomy (12D / 66-Component Wedge Product Orientational Mismatch)
 * ========================================================================== */

class BivectorHolonomy {
public:
    static constexpr size_t kDim        = 12;
    static constexpr size_t kComponents = 66; // C(12, 2) = 66

    using Vec12      = std::array<double, kDim>;
    using Bivector66 = std::array<double, kComponents>;

    // Exact exterior (wedge) product: B_{ij} = x_i * y_j - x_j * y_i (0 <= i < j < 12)
    static Bivector66 wedge(const Vec12& x, const Vec12& y) noexcept;
    static double     norm(const Bivector66& b) noexcept;
    static Bivector66 accumulate_loop(const std::vector<Vec12>& loop_frames) noexcept;
    static double     orientational_mismatch(const std::vector<Vec12>& loop_frames) noexcept;
};

/* ============================================================================
 * 7. RlsCognitiveController (128-bit / Q16 Multi-Head RLS for 16 Failure Modes)
 * ========================================================================== */

struct PreventiveHint {
    uint8_t     failure_mode_id = 0;
    std::string mode_name;
    int32_t     predicted_risk_q16 = 0;
    std::string action_hint;
};

class RlsCognitiveController {
public:
    static constexpr uint32_t kNumFailureModes = 16;
    static constexpr uint32_t kFeatureDim      = 8;

    using FeatureVecQ16 = std::array<int32_t, kFeatureDim>;
    using PredictionVec = std::array<int32_t, kNumFailureModes>;

    explicit RlsCognitiveController(int32_t lambda_q16 = 64225, int32_t init_cov_q16 = 65536 * 4);

    PredictionVec               predict(const FeatureVecQ16& x_q16) const noexcept;
    void                        update(const FeatureVecQ16& x_q16, const PredictionVec& y_q16) noexcept;
    std::vector<PreventiveHint> emit_preventive_hints(const PredictionVec& preds_q16,
                                                      int32_t threshold_q16 = 32768) const;

    static std::string_view failure_mode_name(uint8_t mode_id) noexcept;
    static std::string_view preventive_action_for(uint8_t mode_id) noexcept;

private:
    int32_t lambda_q16_ = 64225; // ~0.98 in Q16
    std::array<std::array<int32_t, kFeatureDim>, kNumFailureModes> w_{};
    std::array<std::array<std::array<int32_t, kFeatureDim>, kFeatureDim>, kNumFailureModes> p_{};
};

/* ============================================================================
 * 8. GNNPUCTMCTS (MetaGNN Seal-Probability Prior + Transposition Table)
 * ========================================================================== */

struct MctsAction {
    uint32_t action_id   = 0;
    uint32_t target_node = 0;
    double   prior_prob  = 0.0; // derived from MetaGNN p_seal_q16
};

struct MctsActionStats {
    uint32_t action_id = 0;
    uint32_t visits    = 0;
    double   q_value   = 0.0;
    double   prior     = 0.0;
};

/* Pairwise branch-agreement metric configuration for the measured MCTS
 * interference selection (see multihop_synthesis).
 *
 * Defaults keep the value-first rule: a shared evaluated leaf is the primary
 * evidence (value_weight = 1.0) and path overlap is only a fallback when no
 * leaf is shared (path_weight = 0.0). Raise path_weight (for example to 1.0)
 * to blend 2*Jaccard-1 into the score whenever both kinds of evidence exist.
 * min_shared_evidence is the minimum Jaccard overlap required before a pair is
 * scored at all; below it the pair is typed orthogonal (0.0,
 * NODATA:insufficient-shared-evidence) instead of being scored from a single
 * coincidental state. All weights are relative and non-negative. */
struct AgreementMetricConfig {
    double value_weight        = 1.0;
    double path_weight         = 0.0;
    double min_shared_evidence = 0.0;
};

enum class AgreementSource {
    NotApplied,
    MeasuredBranchContent,
    HeuristicQValues,
};

const char* agreement_source_label(AgreementSource source) noexcept;

struct BranchInterferenceScore {
    std::string id;
    double      verifier_score     = 0.0;
    /* theta_b in [0, pi], relative to the highest-scoring (then id-smallest)
     * reference branch, whose phase is 0. */
    double      phase_radians      = 0.0;
    double      amplitude          = 0.0;  /* r_b */
    /* Branch-aligned consensus power Re(z_b * conj(Z)) = z_b . Z.
     * One branch: r^2. In phase: constructive. Opposite: negative. A
     * contradictory pair of equal scores: 0. */
    double      interference_power = 0.0;
    /* 1-based rank: interference_power desc, verifier_score desc, id asc. */
    int         rank               = 0;
};

/* Labelled record of one root-selection decision. `agreement` is the exact
 * measured matrix that was used (or computed but not applied when the
 * cut-wire is set); `agreement_digest` is a stable FNV-1a digest of it for
 * compact receipts; `ranked_action_ids` is the interference order. */
struct MctsInterferenceReceipt {
    AgreementSource source = AgreementSource::NotApplied;
    bool            cut_wire_puct_only = false;
    bool            agreement_measured = false;
    std::vector<std::vector<double>>  agreement;
    uint64_t        agreement_digest = 0;
    std::vector<uint32_t> ranked_action_ids;
    std::vector<BranchInterferenceScore> ranked;
};

struct MctsSearchResult {
    uint32_t                     best_action_id      = 0;
    double                       best_q_value        = 0.0;
    uint32_t                     total_simulations   = 0;
    uint32_t                     transposition_hits  = 0;
    std::vector<MctsActionStats> action_stats;
    /* Populated by GNNPUCTMCTS::search(): the labelled interference receipt
     * for the root selection it actually performed. */
    MctsInterferenceReceipt     receipt;
};

class GNNPUCTMCTS {
public:
    using ExpandFn   = std::function<std::vector<MctsAction>(uint64_t state_hash, uint32_t depth)>;
    using StepFn     = std::function<uint64_t(uint64_t state_hash, uint32_t action_id)>;
    using EvaluateFn = std::function<double(uint64_t state_hash, uint32_t depth)>;

    explicit GNNPUCTMCTS(double c_puct = 1.4142135623730951);

    // Converts MetaGNN seal probabilities (p_seal_q16) into normalized priors for candidate actions
    static std::vector<MctsAction> priors_from_metagnn(const MetaGnnOutput& gnn_out,
                                                       const std::vector<uint32_t>& candidate_nodes);

    MctsSearchResult search(uint64_t root_state_hash,
                            uint32_t simulations,
                            uint32_t max_depth,
                            const ExpandFn& expand_fn,
                            const StepFn& step_fn,
                            const EvaluateFn& eval_fn);

    size_t transposition_table_size() const noexcept { return tt_.size(); }
    void   clear_transposition_table() noexcept { tt_.clear(); }

    /* Agreement metric used for the measured root selection. Defaults keep the
     * documented value-first rule; see AgreementMetricConfig. */
    void set_agreement_config(const AgreementMetricConfig& config) noexcept { agreement_config_ = config; }
    const AgreementMetricConfig& agreement_config() const noexcept { return agreement_config_; }

private:
    struct TtEntry {
        uint32_t                     visits = 0;
        double                       value_sum = 0.0;
        bool                         expanded = false;
        std::vector<MctsActionStats> edges;
    };

    double                                 c_puct_ = 1.4142135623730951;
    std::unordered_map<uint64_t, TtEntry>  tt_;
    AgreementMetricConfig                  agreement_config_{};
};

/* ============================================================================
 * 9. CegisSketchSolver (Interval Arithmetic + Counterexample-Guided Synthesis)
 * ========================================================================== */

struct Interval {
    int64_t lo = 0;
    int64_t hi = 0;

    constexpr bool empty() const noexcept { return lo > hi; }
    constexpr int64_t width() const noexcept { return empty() ? 0 : (hi - lo); }
    constexpr bool contains(int64_t v) const noexcept { return v >= lo && v <= hi; }
    constexpr bool overlaps(const Interval& o) const noexcept { return lo <= o.hi && o.lo <= hi; }

    static Interval add(const Interval& a, const Interval& b) noexcept;
    static Interval sub(const Interval& a, const Interval& b) noexcept;
    static Interval mul(const Interval& a, const Interval& b) noexcept;
};

struct SketchHole {
    std::string name;
    Interval    domain{0, 0};
};

struct CegisCounterexample {
    std::vector<int64_t> witness_inputs;
    std::string          reason;
};

struct CegisResult {
    bool                             solved                  = false;
    std::vector<int64_t>             assignment;
    uint32_t                         iterations              = 0;
    uint32_t                         counterexamples_learned = 0;
    uint32_t                         candidates_pruned       = 0;
};

class CegisSketchSolver {
public:
    // Verifier returns std::nullopt if candidate assignment satisfies specification,
    // or a CegisCounterexample if refuted.
    using VerifyFn      = std::function<std::optional<CegisCounterexample>(const std::vector<int64_t>&)>;
    // Counterexample checker returns true if candidate satisfies the recorded counterexample
    using CheckCexFn    = std::function<bool(const std::vector<int64_t>&, const CegisCounterexample&)>;
    // Optional interval feasibility oracle for branch-and-bound pruning
    using IntervalOkFn  = std::function<bool(const std::vector<Interval>&)>;

    CegisSketchSolver() = default;

    CegisResult solve(const std::vector<SketchHole>& holes,
                      const VerifyFn& verify_fn,
                      const CheckCexFn& check_cex_fn,
                      const IntervalOkFn& interval_ok_fn = {},
                      uint32_t max_iterations = 256) const;
};

/* ============================================================================
 * 10. CurvatureCalibratedQHDPartitioner, Hostile3PersonaBoard & ArgonPlus12AxisScoreboard
 * ========================================================================== */

struct QhdPartitionResult {
    std::vector<uint32_t> assignments;
    uint32_t              num_shards    = 0;
    double                modularity    = 0.0;
    double                lease_penalty = 0.0;
    double                objective     = 0.0; // modularity - lease_penalty
};

class CurvatureCalibratedQHDPartitioner {
public:
    CurvatureCalibratedQHDPartitioner() = default;

    // Co-edit coupling matrix (N x N symmetric), optional curvature weights (size N),
    // partition into up to max_shards maximizing modularity minus lease_penalty_weight * cross_shard_cost
    QhdPartitionResult partition(const std::vector<std::vector<double>>& coedit_matrix,
                                 const std::vector<double>& node_curvatures,
                                 uint32_t max_shards = 4,
                                 double lease_penalty_weight = 0.15) const;
};

struct PatchProposal {
    std::string proposal_id;
    bool        v49_axiomatic_ok     = true;
    bool        has_certified_proof  = true;
    double      risk_score           = 0.0;
    bool        zero_clamping_seen   = false;
    uint32_t    blast_radius_nodes   = 0;
    uint32_t    max_blast_budget     = 64;
    double      latency_delta_pct    = 0.0;
    double      max_latency_delta_pct = 5.0;
    bool        tests_present        = true;
};

struct PersonaVote {
    std::string persona_name;
    bool        approved       = false;
    double      severity_score = 0.0;
    std::string rationale;
};

struct BoardVerdict {
    bool                     approved = false;
    uint32_t                 approvals = 0;
    std::array<PersonaVote, 3> votes;
};

class Hostile3PersonaBoard {
public:
    Hostile3PersonaBoard() = default;
    BoardVerdict evaluate(const PatchProposal& proposal) const;
};

struct AxisScore {
    std::string name;
    double      score  = 0.0; // [0.0, 1.0]
    double      weight = 1.0;
};

struct ArgonPlusReport {
    bool                       passed         = false;
    double                     weighted_ratio = 0.0;
    double                     min_axis_score = 1.0;
    std::vector<std::string>   failing_axes;
};

class ArgonPlus12AxisScoreboard {
public:
    static constexpr size_t kNumAxes             = 12;
    static constexpr double ARGON_PLUS_MIN_RATIO = 0.95;

    ArgonPlus12AxisScoreboard() = default;

    ArgonPlusReport evaluate(const std::array<AxisScore, kNumAxes>& axes) const;
};

} // namespace cyber::cognitive
