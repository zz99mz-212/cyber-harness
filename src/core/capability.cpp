#include "cyber/capability.hpp"

#include "cyber/adaptive_intelligence_tuner.hpp"
#include "cyber/agent_history.hpp"
#include "cyber/belief_state.hpp"
#include "cyber/bottleneck.hpp"
#include "cyber/bridge_certify.hpp"
#include "cyber/bridge_elicitation.hpp"
#include "cyber/cellular_sheaf.hpp"
#include "cyber/clause_repair.hpp"
#include "cyber/cognitive.hpp"
#include "cyber/context_epoch.hpp"
#include "cyber/control.hpp"
#include "cyber/conversation.hpp"
#include "cyber/core.hpp"
#include "cyber/dimensionality_geometry.hpp"
#include "cyber/embedding_bridge.hpp"
#include "cyber/energy_verifier.hpp"
#include "cyber/experiment_receipt.hpp"
#include "cyber/fortress.hpp"
#include "cyber/frontier_dm_vne.hpp"
#include "cyber/frontier_lorentz_index.hpp"
#include "cyber/frontier_mi_coupling.hpp"
#include "cyber/frontier_mps_kv_seam.hpp"
#include "cyber/frontier_planner.hpp"
#include "cyber/frontier_sb_qubo.hpp"
#include "cyber/frontier_superposition.hpp"
#include "cyber/frontier_tempering.hpp"
#include "cyber/hardware.hpp"
#include "cyber/hybrid_model_router.hpp"
#include "cyber/hnsw.hpp"
#include "cyber/homeostatic_governor.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/kg.hpp"
#include "cyber/knowledge_mobilizer.hpp"
#include "cyber/llama_bridge.hpp"
#include "cyber/metrology.hpp"
#include "cyber/model_lab.hpp"
#include "cyber/patch_engine.hpp"
#include "cyber/physics_latent/syntergic_field.hpp"
#include "cyber/rdf.hpp"
#include "cyber/reason/reasoning_engine.hpp"
#include "cyber/recursive_engine.hpp"
#include "cyber/resources.hpp"
#include "cyber/runtime.hpp"
#include "cyber/sandbox.hpp"
#include "cyber/self_model.hpp"
#include "cyber/sheaf_efe_forager.hpp"
#include "cyber/sparql.hpp"
#include "cyber/specialist_bridge.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/statistics.hpp"
#include "cyber/storage.hpp"
#include "cyber/substrate12d.hpp"
#include "cyber/taste.hpp"
#include "cyber/tournament.hpp"
#include "cyber/workspace_index.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <numbers>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

namespace cyber::capability {

namespace {
/* Process-local pipeline evidence. Never derived from a symbol table. */
std::atomic<PipelineRuntimeState> g_pipeline_state{PipelineRuntimeState::Absent};
/* Process-local substrate evidence: set only after the 12-D kernel ran. */
std::atomic<uint64_t> g_substrate_dispatches{0};
/* Process-local transfer-ledger evidence: set only by `cyber transfer-check`. */
std::atomic<TransferRuntimeState> g_transfer_state{TransferRuntimeState::Absent};
/* Process-local self-upgrade evidence: set only by `cyber upgrade <leg>`. */
std::atomic<UpgradeRuntimeState> g_upgrade_state{UpgradeRuntimeState::Absent};
/* Process-local generative-loop evidence: set only when the loop actually ran. */
std::atomic<GenerativeRuntimeState> g_generative_state{GenerativeRuntimeState::Absent};
/* Process-local self-check call-path evidence: set only by run_self_check. */
std::atomic<bool> g_self_check_ran{false};
/* Last typed reason for the opt-in tier-A libllama live probe. Fresh process
 * starts "not requested" so the capability stays honest NoData until the
 * shipped self-check actually requests and runs the probe. */
std::mutex  g_tier_a_probe_reason_mu;
std::string g_tier_a_probe_reason = "NODATA:tier-a-probe-not-requested";

void set_tier_a_probe_reason(std::string reason) {
    std::lock_guard<std::mutex> lock(g_tier_a_probe_reason_mu);
    g_tier_a_probe_reason = std::move(reason);
}

std::string get_tier_a_probe_reason() {
    std::lock_guard<std::mutex> lock(g_tier_a_probe_reason_mu);
    return g_tier_a_probe_reason;
}

/* Defined with the frontier canaries; declared here so the public binding
 * helpers above can use it without reordering the translation unit. */
std::string resolve_tier_a_gguf_path();
/* Receipt bound to the self-check call path: the SHA-256 of the exact
 * capability manifest the check executed over (CapabilityRegistry::sha256_hex).
 * Written by run_self_check before any probe runs; a call-path claim without it
 * is reported as NODATA:runtime-evidence, never admissible. */
std::mutex  g_self_check_receipt_mu;
std::string g_self_check_receipt;

/* Runtime evidence receipts, keyed by capability id. Only a 64-hex value is
 * ever stored; a recorder that cannot name the artifact it persisted stores
 * nothing and the evidence stays receipt-less (typed NODATA, not admissible). */
std::mutex g_runtime_receipt_mu;
std::map<std::string, std::string> g_runtime_receipts;

void store_runtime_receipt(std::string_view cap_id, std::string_view receipt) {
    if (cap_id.empty() || receipt.size() != 64) return;
    for (const char c : receipt) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return;
    }
    std::lock_guard<std::mutex> lock(g_runtime_receipt_mu);
    g_runtime_receipts[std::string(cap_id)] = std::string(receipt);
}

std::string runtime_receipt_for(std::string_view cap_id) {
    std::lock_guard<std::mutex> lock(g_runtime_receipt_mu);
    const auto it = g_runtime_receipts.find(std::string(cap_id));
    return it == g_runtime_receipts.end() ? std::string{} : it->second;
}

/* Process-local Plan 32-44 / Wave 4 canary table (0=Absent, 1=Exercised, 2=Observed). */
enum class FrontierCanaryState : uint8_t { Absent = 0, Exercised = 1, Observed = 2 };

constexpr std::array<std::string_view, 29> kFrontierCanaryIds = {
    /* Plan 32-38 (10) */
    "belief.state",
    "repair.clause_mask",
    "verify.energy_vector",
    "control.bridge_elicitation",
    "experiment.receipt_validator",
    "control.homeostatic_governor",
    "kg.workspace_sheaf",
    "cognitive.sheaf_efe_forager",
    "frontier.planner_nb_tropical",
    "frontier.tempering_sampler",
    /* Plan 39 / Wave 4 (10) */
    "bridge.procrustes_avx2",
    "bridge.gw_ot_align",
    "bridge.writeback_firewall",
    "bridge.tier_a_libllama",
    "bridge.metrology_judge",
    "cognitive.knowledge_mobilizer",
    "cognitive.dual_mode_chat",
    "frontier.dm_vne",
    "frontier.sb_qubo",
    "frontier.lorentz_index",
    /* Plan 40 / Wave 3 (3) */
    "reason.causal_engine",
    "physics.syntergic_ghrr",
    "control.recursive_engine",
    /* Plan 44 / Wave 12 frontier physics-grounded control (5) */
    "frontier.superposition",
    "frontier.mi_coupling",
    "control.adaptive_intelligence_tuner",
    "control.quiet_hours_dev_mode",
    "frontier.tensor_train_mps",
    /* Plan 47 / R58 dimensionality geometry (1) */
    "geometry.dimensionality",
};

std::array<std::atomic<uint8_t>, kFrontierCanaryIds.size()> g_frontier_canary_states{};

int frontier_canary_index(std::string_view cap_id) noexcept {
    for (size_t i = 0; i < kFrontierCanaryIds.size(); ++i) {
        if (kFrontierCanaryIds[i] == cap_id) return static_cast<int>(i);
    }
    return -1;
}

FrontierCanaryState frontier_canary_state(std::string_view cap_id) noexcept {
    const int idx = frontier_canary_index(cap_id);
    if (idx < 0) return FrontierCanaryState::Absent;
    return static_cast<FrontierCanaryState>(
        g_frontier_canary_states[static_cast<size_t>(idx)].load(std::memory_order_acquire));
}

std::string runtime_canary_receipt(std::string_view cap_id) {
    return runtime_receipt_for(cap_id);
}

void store_frontier_canary_receipt(std::string_view cap_id, const std::string& receipt) {
    store_runtime_receipt(cap_id, receipt);
}
} // namespace

std::string tier_a_libllama_default_gguf_path() {
    return resolve_tier_a_gguf_path();
}

bool tier_a_libllama_probe_auto_enabled() noexcept {
    if (!resolve_tier_a_gguf_path().empty()) return true;
    return cyber::control::libllama_linked_in_process();
}

const char* tier_a_libllama_probe_nodata_reason() noexcept {
    thread_local std::string reason;
    reason = get_tier_a_probe_reason();
    return reason.c_str();
}

const char* cap_state_name(CapState state) noexcept {
    switch (state) {
        case CapState::Declared:  return "Declared";
        case CapState::Reachable: return "Reachable";
        case CapState::Exercised: return "Exercised";
        case CapState::Observed:  return "Observed";
        case CapState::NoData:    return "NoData";
        case CapState::Failed:    return "Failed";
    }
    return "NoData";
}

const char* probe_kind_name(ProbeKind kind) noexcept {
    switch (kind) {
        case ProbeKind::EntryPoint: return "EntryPoint";
        case ProbeKind::CallPath:   return "CallPath";
        case ProbeKind::Canary:     return "Canary";
        case ProbeKind::Behaviour:  return "Behaviour";
        case ProbeKind::Symbol:     return "Symbol";
    }
    return "Symbol";
}

const char* pipeline_runtime_state_name(PipelineRuntimeState state) noexcept {
    switch (state) {
        case PipelineRuntimeState::Absent:          return "Absent";
        case PipelineRuntimeState::CallPathPresent: return "CallPathPresent";
        case PipelineRuntimeState::Exercised:       return "Exercised";
        case PipelineRuntimeState::Observed:        return "Observed";
    }
    return "Absent";
}

void record_pipeline_call_path() noexcept {
    PipelineRuntimeState expected = PipelineRuntimeState::Absent;
    (void)g_pipeline_state.compare_exchange_strong(
        expected, PipelineRuntimeState::CallPathPresent,
        std::memory_order_acq_rel, std::memory_order_acquire);
}

void record_pipeline_canary(bool receipt_persisted, bool telemetry_pushed,
                            std::string_view receipt_sha256) noexcept {
    g_pipeline_state.store(receipt_persisted && telemetry_pushed
                               ? PipelineRuntimeState::Observed
                               : PipelineRuntimeState::Exercised,
                           std::memory_order_release);
    try {
        store_runtime_receipt("ctl.autonomous_pipeline.run_cycle", receipt_sha256);
    } catch (...) {
        /* Allocation failure leaves the evidence receipt-less: fail closed. */
    }
}

PipelineRuntimeState pipeline_runtime_state() noexcept {
    return g_pipeline_state.load(std::memory_order_acquire);
}

const char* substrate_runtime_state_name(SubstrateRuntimeState state) noexcept {
    switch (state) {
        case SubstrateRuntimeState::Absent:    return "Absent";
        case SubstrateRuntimeState::Exercised: return "Exercised";
    }
    return "Absent";
}

void record_substrate12d_dispatch(uint32_t planes_processed) noexcept {
    g_substrate_dispatches.fetch_add(planes_processed, std::memory_order_acq_rel);
}

uint64_t substrate12d_dispatch_count() noexcept {
    return g_substrate_dispatches.load(std::memory_order_acquire);
}

SubstrateRuntimeState substrate_runtime_state() noexcept {
    return substrate12d_dispatch_count() > 0 ? SubstrateRuntimeState::Exercised
                                             : SubstrateRuntimeState::Absent;
}

const char* transfer_runtime_state_name(TransferRuntimeState state) noexcept {
    switch (state) {
        case TransferRuntimeState::Absent:    return "Absent";
        case TransferRuntimeState::Exercised: return "Exercised";
        case TransferRuntimeState::Observed:  return "Observed";
    }
    return "Absent";
}

void record_transfer_check_canary(bool receipt_emitted,
                                  std::string_view receipt_sha256) noexcept {
    const TransferRuntimeState next = receipt_emitted ? TransferRuntimeState::Observed
                                                      : TransferRuntimeState::Exercised;
    TransferRuntimeState current = g_transfer_state.load(std::memory_order_acquire);
    /* Never downgrade Observed -> Exercised within a process. */
    while (static_cast<int>(next) > static_cast<int>(current)) {
        if (g_transfer_state.compare_exchange_weak(current, next,
                                                  std::memory_order_acq_rel,
                                                  std::memory_order_acquire)) {
            break;
        }
    }
    try {
        store_runtime_receipt("kg.transfer_ledger", receipt_sha256);
    } catch (...) {
    }
}

TransferRuntimeState transfer_runtime_state() noexcept {
    return g_transfer_state.load(std::memory_order_acquire);
}

const char* upgrade_runtime_state_name(UpgradeRuntimeState state) noexcept {
    switch (state) {
        case UpgradeRuntimeState::Absent:    return "Absent";
        case UpgradeRuntimeState::Exercised: return "Exercised";
        case UpgradeRuntimeState::Observed:  return "Observed";
    }
    return "Absent";
}

void record_upgrade_canary(bool receipt_persisted,
                           std::string_view receipt_sha256) noexcept {
    const UpgradeRuntimeState next = receipt_persisted ? UpgradeRuntimeState::Observed
                                                       : UpgradeRuntimeState::Exercised;
    UpgradeRuntimeState current = g_upgrade_state.load(std::memory_order_acquire);
    /* Never downgrade Observed -> Exercised within a process. */
    while (static_cast<int>(next) > static_cast<int>(current)) {
        if (g_upgrade_state.compare_exchange_weak(current, next,
                                                 std::memory_order_acq_rel,
                                                 std::memory_order_acquire)) {
            break;
        }
    }
    try {
        store_runtime_receipt("upgrade.self", receipt_sha256);
    } catch (...) {
    }
}

UpgradeRuntimeState upgrade_runtime_state() noexcept {
    return g_upgrade_state.load(std::memory_order_acquire);
}

const char* generative_runtime_state_name(GenerativeRuntimeState state) noexcept {
    switch (state) {
        case GenerativeRuntimeState::Absent:    return "Absent";
        case GenerativeRuntimeState::Exercised: return "Exercised";
        case GenerativeRuntimeState::Observed:  return "Observed";
    }
    return "Absent";
}

void record_generative_discovery_canary(bool receipt_persisted,
                                        bool telemetry_pushed,
                                        std::string_view receipt_sha256) noexcept {
    const GenerativeRuntimeState next =
        (receipt_persisted && telemetry_pushed) ? GenerativeRuntimeState::Observed
                                               : GenerativeRuntimeState::Exercised;
    GenerativeRuntimeState current = g_generative_state.load(std::memory_order_acquire);
    /* Never downgrade Observed -> Exercised within a process. */
    while (static_cast<int>(next) > static_cast<int>(current)) {
        if (g_generative_state.compare_exchange_weak(current, next,
                                                     std::memory_order_acq_rel,
                                                     std::memory_order_acquire)) {
            break;
        }
    }
    try {
        store_runtime_receipt("cognitive.generative_discovery", receipt_sha256);
    } catch (...) {
    }
}

GenerativeRuntimeState generative_discovery_runtime_state() noexcept {
    return g_generative_state.load(std::memory_order_acquire);
}

bool record_frontier_canary(std::string_view cap_id, bool receipt_persisted,
                            bool telemetry_observed) noexcept {
    const int idx = frontier_canary_index(cap_id);
    if (idx < 0) return false;
    const uint8_t next = static_cast<uint8_t>(
        (receipt_persisted && telemetry_observed) ? FrontierCanaryState::Observed
                                                  : FrontierCanaryState::Exercised);
    auto& slot = g_frontier_canary_states[static_cast<size_t>(idx)];
    uint8_t current = slot.load(std::memory_order_acquire);
    /* Never downgrade Observed -> Exercised within a process. */
    while (next > current) {
        if (slot.compare_exchange_weak(current, next,
                                       std::memory_order_acq_rel,
                                       std::memory_order_acquire)) {
            break;
        }
    }
    return true;
}

bool frontier_canary_promoted(std::string_view cap_id) noexcept {
    return frontier_canary_state(cap_id) != FrontierCanaryState::Absent;
}

namespace {

/* ---------------------------------------------------------------- JSON --- */

void append_json_string(std::string& out, std::string_view in) {
    out.push_back('"');
    for (const char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(static_cast<unsigned char>(c) >> 4) & 0xF]);
                    out.push_back(kHex[static_cast<unsigned char>(c) & 0xF]);
                } else {
                    out.push_back(c);
                }
                break;
        }
    }
    out.push_back('"');
}

std::vector<std::string> sorted_copy(std::vector<std::string> values) {
    std::sort(values.begin(), values.end());
    return values;
}

/* ------------------------------------------------------------- probes --- */

/* Outcome of one built-in behaviour probe. A probe that runs but produces no
 * observable result is NOT a pass: proved stays false and reason is typed.
 *
 * `evidence_sha256` is the receipt: the SHA-256 of a canonical rendering of
 * the concrete post-state the probe observed (the WAL row it read back, the
 * Merkle root it verified, the PCSR query result it got after reopening, the
 * captured MCP exchange, ...). A probe that proves something MUST hand back a
 * 64-hex receipt; `proved` without one is a typed absence, never Exercised. */
struct ProbeOutcome {
    bool        proved = false;
    std::string reason;          /* NODATA:<module>:<detail> when !proved */
    std::string evidence_sha256; /* 64-hex over the observed post-state */

    ProbeOutcome() = default;
    ProbeOutcome(bool proved_in, std::string reason_in)
        : proved(proved_in), reason(std::move(reason_in)) {}
    ProbeOutcome(bool proved_in, std::string reason_in, std::string receipt_in)
        : proved(proved_in), reason(std::move(reason_in)),
          evidence_sha256(std::move(receipt_in)) {}
};

/* A receipt is exactly 64 lowercase hex characters. Anything else is not a
 * receipt and cannot promote a capability. */
bool is_receipt(std::string_view value) {
    if (value.size() != 64) return false;
    for (const char c : value) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

/* Typed reason for a receipt that cannot bind evidence. Empty for a valid
 * 64-hex receipt; a 63-hex / 65-hex / non-hex value names exactly why it was
 * refused instead of collapsing to a generic absence. */
std::string receipt_rejection(std::string_view value) {
    if (value.empty()) return "NODATA:no-evidence-receipt";
    if (value.size() != 64) {
        return "NODATA:malformed-receipt:length-" + std::to_string(value.size());
    }
    for (const char c : value) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return "NODATA:malformed-receipt:non-hex";
        }
    }
    return {};
}

/* Canonical receipt over a probe's observed post-state: SHA-256 of each part
 * followed by a newline, so part boundaries are unambiguous. */
template <typename... Parts>
std::string receipt_of(const Parts&... parts) {
    std::string body;
    auto append = [&body](const auto& part) {
        body.append(part);
        body.push_back('\n');
    };
    (append(parts), ...);
    return cyber::core::sha256_hex(body);
}

/* Raw bytes of a trivially copyable array as a receipt part. */
template <typename T>
std::string bytes_of(const T* data, size_t count) {
    static_assert(std::is_trivially_copyable_v<T>, "receipt parts must be trivially copyable");
    return std::string(reinterpret_cast<const char*>(data), count * sizeof(T));
}

/* Scratch directory under the approved /tmp/opencode root. Removed on scope
 * exit; a stale directory from a crashed run is cleared first. */
struct ProbeTempDir {
    std::filesystem::path path;

    explicit ProbeTempDir(const char* tag) {
        path = std::filesystem::path("/tmp/opencode") /
               (std::string("cap_probe_") + tag + "_" + std::to_string(::getpid()));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }
    ~ProbeTempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    ProbeTempDir(const ProbeTempDir&) = delete;
    ProbeTempDir& operator=(const ProbeTempDir&) = delete;
};

/* --- context epoch store: open, append, reconstruct, verify -------------- */
ProbeOutcome probe_context_epoch() {
    ProbeTempDir tmp("epoch");
    cyber::epoch::ContextEpochStore store;
    std::string err;
    if (!store.open((tmp.path / "epoch.db").string(), err)) {
        return {false, "NODATA:context-epoch:open-failed"};
    }
    const std::string baseline = cyber::core::sha256_hex("baseline");
    const std::string snapshot = cyber::core::sha256_hex("snapshot");
    const std::vector<std::string> messages = {"system: alpha", "system: beta"};
    const uint64_t epoch =
        store.append(0, baseline, snapshot, messages, "capability-probe", err);
    if (epoch == 0) return {false, "NODATA:context-epoch:append-failed"};

    std::vector<std::string> rebuilt;
    if (!store.reconstruct(epoch, &rebuilt, err)) {
        return {false, "NODATA:context-epoch:reconstruct-failed"};
    }
    if (rebuilt.size() != 2 + messages.size() || rebuilt[0] != baseline ||
        rebuilt[1] != snapshot || rebuilt[2] != messages[0] ||
        rebuilt[3] != messages[1]) {
        return {false, "NODATA:context-epoch:reconstruct-mismatch"};
    }
    std::string why;
    if (!store.verify(&why)) return {false, "NODATA:context-epoch:verify-failed"};
    return {true, {},
            receipt_of("context-epoch", std::to_string(epoch), baseline, snapshot,
                       rebuilt[2], rebuilt[3])};
}

/* --- HNSW: insert, search, remove ---------------------------------------- */
ProbeOutcome probe_hnsw() {
    cyber::ann::HnswIndex index({}, cyber::ann::Metric::L2);
    const float origin[4] = {0.0F, 0.0F, 0.0F, 0.0F};
    const float e1[4]     = {1.0F, 0.0F, 0.0F, 0.0F};
    const float e2[4]     = {0.0F, 1.0F, 0.0F, 0.0F};
    index.insert(1, origin, 4);
    index.insert(2, e1, 4);
    index.insert(3, e2, 4);
    if (index.size() != 3) return {false, "NODATA:hnsw:insert"};

    const auto hits = index.search(origin, 4, 2);
    if (hits.empty() || hits.front().first != 1) {
        return {false, "NODATA:hnsw:search"};
    }
    if (!index.remove(2) || index.contains(2) || index.size() != 2) {
        return {false, "NODATA:hnsw:remove"};
    }
    return {true, {},
            receipt_of("hnsw", std::to_string(index.size()),
                       std::to_string(hits.front().first),
                       std::to_string(hits.front().second),
                       std::to_string(index.contains(2)))};
}

/* --- bottleneck diagnosis on a tiny fixture ----------------------------- */
ProbeOutcome probe_bottleneck() {
    cyber::diag::WorkloadSpec spec;
    spec.name              = "capability_probe";
    spec.source_file       = "src/core/capability.cpp";
    spec.symbol            = "probe_bottleneck";
    spec.working_set_bytes = 64 * 1024;
    spec.expected_ops      = 1024;
    auto sink              = std::make_shared<uint64_t>(0);
    spec.run               = [sink] {
        std::vector<uint32_t> data(1024, 1);
        uint64_t sum = 0;
        for (const uint32_t value : data) sum += value;
        *sink += sum;
    };
    const cyber::diag::BottleneckReport report = cyber::diag::diagnose(spec, 3);
    if (*sink == 0) return {false, "NODATA:bottleneck:workload-did-not-run"};
    if (report.sha256.size() != 64) {
        return {false, "NODATA:bottleneck:no-diagnosis-receipt"};
    }
    if (report.evidence.empty()) return {false, "NODATA:bottleneck:no-evidence"};
    return {true, {},
            receipt_of("bottleneck", report.sha256, std::to_string(*sink),
                       std::to_string(report.evidence.size()))};
}

/* --- hypothesis tournament: two trivial prototypes ---------------------- */
ProbeOutcome probe_tournament() {
    cyber::tour::TournamentConfig cfg;
    cfg.max_hypotheses = 2;
    cfg.max_parallel   = 2;
    cfg.min_improvement = 0.01;
    cyber::tour::Tournament tournament(cfg);

    cyber::tour::Hypothesis first;
    first.id = "h1"; first.thesis = "first"; first.mechanism = "probe"; first.source = "probe";
    cyber::tour::Hypothesis second;
    second.id = "h2"; second.thesis = "second"; second.mechanism = "probe"; second.source = "probe";
    if (!tournament.add(first) || !tournament.add(second)) {
        return {false, "NODATA:tournament:add"};
    }

    std::vector<cyber::tour::PrototypeSpec> specs;
    specs.push_back({first, [] {
        cyber::tour::PrototypeResult r;
        r.ok = true; r.primary_metric = 1.0; r.secondary_metric = 1.0; r.secondary_metric2 = 1.0;
        return r;
    }});
    specs.push_back({second, [] {
        cyber::tour::PrototypeResult r;
        r.ok = true; r.primary_metric = 2.0; r.secondary_metric = 1.0; r.secondary_metric2 = 1.0;
        return r;
    }});

    const std::vector<cyber::tour::PrototypeResult> results = tournament.run(specs);
    if (results.size() != 2) return {false, "NODATA:tournament:results"};
    for (const auto& result : results) {
        if (!result.ok) return {false, "NODATA:tournament:prototype-failed"};
    }
    if (tournament.receipt_sha256().size() != 64) {
        return {false, "NODATA:tournament:no-receipt"};
    }
    if (tournament.pareto_front().empty()) {
        return {false, "NODATA:tournament:empty-front"};
    }
    const std::optional<size_t> winner = tournament.winner();
    if (!winner.has_value() || *winner >= results.size() ||
        results[*winner].primary_metric != 2.0) {
        return {false, "NODATA:tournament:winner"};
    }
    return {true, {},
            receipt_of("tournament", tournament.receipt_sha256(),
                       std::to_string(*winner),
                       std::to_string(tournament.pareto_front().size()),
                       std::to_string(results[*winner].primary_metric))};
}

/* --- taste profile: score a text and round-trip its canonical form ------- */
ProbeOutcome probe_taste() {
    const cyber::taste::TasteProfile profile = cyber::taste::default_taste_profile();
    if (profile.sha256.size() != 64) return {false, "NODATA:taste:no-profile-digest"};

    const cyber::taste::TasteScore score = cyber::taste::score_text(
        profile,
        "measured receipt with avx2 cache-line alignment and deterministic sorted order");
    if (!std::isfinite(score.score) || score.score < -1.0 || score.score > 1.0) {
        return {false, "NODATA:taste:score-out-of-range"};
    }
    if (score.hits.empty()) return {false, "NODATA:taste:no-rule-fired"};

    cyber::taste::TasteProfile parsed;
    std::string err;
    if (!cyber::taste::parse_taste(cyber::taste::to_toml(profile), &parsed, &err)) {
        return {false, "NODATA:taste:parse-roundtrip"};
    }
    if (cyber::taste::taste_sha256(parsed) != profile.sha256) {
        return {false, "NODATA:taste:digest-roundtrip"};
    }
    return {true, {},
            receipt_of("taste", profile.sha256, cyber::taste::taste_sha256(parsed),
                       std::to_string(score.hits.size()), score.reason)};
}

/* --- patch engine: atomic write + exact replace in /tmp/opencode --------- */
ProbeOutcome probe_patch_engine() {
    ProbeTempDir tmp("patch");
    const std::string file = (tmp.path / "target.txt").string();
    {
        std::ofstream out(file, std::ios::binary);
        if (!out) return {false, "NODATA:patch:create-failed"};
        out << "alpha beta gamma\n";
    }

    cyber::patch::WriteOptions options;
    options.allowed_root = tmp.path;
    /* Anti-vacuity: digest the file before and after the replace. A replace
     * that silently did nothing would leave the digest identical and is
     * RED:vacuous-probe, never a pass. */
    const auto file_state = [&file] {
        std::ifstream in(file, std::ios::binary);
        const std::string bytes((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
        return cyber::core::sha256_hex(bytes);
    };
    cyber::patch::ReplaceResult replaced;
    const MutationProbeResult mutation = run_mutation_probe(file_state, [&] {
        replaced = cyber::patch::replace_exact(file, "beta", "BETA", false, options);
    });
    if (!mutation.proved) return {false, mutation.verdict};
    if (!replaced.ok || replaced.count != 1) {
        return {false, "NODATA:patch:replace-failed"};
    }

    std::ifstream in(file, std::ios::binary);
    const std::string content((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
    if (content != "alpha BETA gamma\n") {
        return {false, "NODATA:patch:replace-mismatch"};
    }

    /* A missing pattern must be a typed refusal, never a silent rewrite. */
    const cyber::patch::ReplaceResult missing =
        cyber::patch::replace_exact(file, "delta", "DELTA", false, options);
    if (missing.ok || missing.err.rfind("NOT_FOUND", 0) != 0) {
        return {false, "NODATA:patch:missing-not-typed"};
    }

    const cyber::patch::WriteResult written =
        cyber::patch::atomic_write(file, std::string_view("omega\n"), options);
    if (!written.ok || written.sha256_after.size() != 64) {
        return {false, "NODATA:patch:atomic-write"};
    }
    return {true, {},
            receipt_of("patch", content, written.sha256_after, missing.err,
                       mutation.pre_digest, mutation.post_digest)};
}

/* One SQLite handle owned by a probe; closed on scope exit. */
struct ProbeSqlite {
    sqlite3* handle = nullptr;
    ProbeSqlite()   = default;
    ~ProbeSqlite() {
        if (handle != nullptr) cyber::sqlite::Api::get().close_v2(handle);
    }
    ProbeSqlite(const ProbeSqlite&)            = delete;
    ProbeSqlite& operator=(const ProbeSqlite&) = delete;
};

bool probe_sqlite_exec(sqlite3* db, const char* sql) {
    const auto& api = cyber::sqlite::Api::get();
    char*       err = nullptr;
    const int   rc  = api.exec(db, sql, nullptr, nullptr, &err);
    if (err != nullptr) api.free(err);
    return rc == SQLITE_OK;
}

/* --- agent history: ingest a synthetic agent DB through the shipped
 * pipeline (`run_ingest` -> importer -> HistoryStore) and observe the ledger
 * row it produces. The source store is a real opencode v2 schema, not the
 * ledger schema written at the source path (which would only prove the probe
 * can discover its own artifact). ------------------------------------------------- */
ProbeOutcome probe_agent_history() {
    ProbeTempDir tmp("history");
    const std::filesystem::path root     = tmp.path / "home";
    const std::filesystem::path source   = root / ".local/share/opencode/opencode.db";
    const std::filesystem::path store_db = tmp.path / "history.db";
    constexpr const char*       kText    = "hello from the capability probe";

    /* Test-only cut-wire, same class as CYBER_PROBE_RDF_MODE: it can only make
     * the probe observe less. With no source fixture the pipeline must report
     * a typed absence, never a pass. */
    const char* mode_env = std::getenv("CYBER_PROBE_AGENT_HISTORY_MODE");
    const std::string mode = mode_env == nullptr ? std::string{} : std::string{mode_env};
    if (mode != "no-fixture") {
        std::error_code ec;
        std::filesystem::create_directories(source.parent_path(), ec);
        if (ec) return {false, "NODATA:agent-history:mkdir"};

        ProbeSqlite fixture;
        try {
            const auto& api = cyber::sqlite::Api::get();
            if (api.open_v2(source.c_str(), &fixture.handle,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                            nullptr) != SQLITE_OK ||
                fixture.handle == nullptr) {
                return {false, "NODATA:agent-history:fixture-open"};
            }
        } catch (const std::exception&) {
            return {false, "NODATA:agent-history:sqlite-unavailable"};
        }

        const std::string schema =
            "CREATE TABLE project(id TEXT PRIMARY KEY, worktree TEXT, name TEXT);"
            "CREATE TABLE session_v2(id TEXT PRIMARY KEY, project_id TEXT, parent_id TEXT, "
            "  directory TEXT, title TEXT);"
            "CREATE TABLE session_message(id TEXT PRIMARY KEY, session_id TEXT, type TEXT, "
            "  seq INTEGER, time_created INTEGER, data TEXT);"
            "CREATE TABLE session_part(message_id TEXT, session_id TEXT, ordinal INTEGER, "
            "  type TEXT, data TEXT);"
            "INSERT INTO project VALUES('proj_probe','/tmp/opencode/probe-project','probe');"
            "INSERT INTO session_v2 VALUES('sess-1','proj_probe',NULL,"
            "  '/tmp/opencode/probe-project','probe');"
            "INSERT INTO session_message VALUES('msg-1','sess-1','user',1,1700000000000,"
            "  '{\"text\":\"hello from the capability probe\"}');"
            "INSERT INTO session_part VALUES('msg-1','sess-1',0,'text',"
            "  '{\"type\":\"text\",\"text\":\"hello from the capability probe\"}');";
        if (!probe_sqlite_exec(fixture.handle, schema.c_str())) {
            return {false, "NODATA:agent-history:fixture-schema"};
        }
    }

    /* The exact functions `cyber history ingest --store <db> --user-root <dir>`
     * calls: discover+import each source, then write the shared ledger. */
    const cyber::history::UserSource     user("probe-user", root);
    const cyber::history::IngestOptions  options;
    const cyber::history::IngestReport   first =
        cyber::history::run_ingest(store_db, {user}, options);
    if (first.records != 1 || first.inserted != 1) {
        std::string reason = "NODATA:agent-history:no-source-rows";
        for (const auto& s : first.sources) {
            if (s.kind != cyber::history::StoreKind::Opencode || s.nodata.empty()) continue;
            const std::string& why = s.nodata.front();
            reason = "NODATA:agent-history:" +
                     (why.rfind("NODATA:", 0) == 0 ? why.substr(7) : why);
            break;
        }
        return {false, reason};
    }
    if (!is_receipt(first.digest)) {
        return {false, "NODATA:agent-history:no-ingest-digest"};
    }

    /* Idempotent re-ingest: the same source rows are deduped, not duplicated. */
    const cyber::history::IngestReport second =
        cyber::history::run_ingest(store_db, {user}, options);
    if (second.inserted != 0 || second.deduped != 1) {
        return {false, "NODATA:agent-history:not-idempotent"};
    }

    /* The same read path `cyber history query|stats` uses. */
    cyber::history::HistoryStore store(store_db);
    const cyber::history::HistoryStats stats = store.stats();
    if (stats.interactions != 1) return {false, "NODATA:agent-history:stats"};
    cyber::history::QueryFilter filter;
    filter.limit = 10;
    const std::vector<cyber::history::InteractionRecord> rows = store.query(filter);
    if (rows.size() != 1 || rows.front().session_id != "sess-1" ||
        rows.front().kind != "user_prompt") {
        return {false, "NODATA:agent-history:query"};
    }
    if (rows.front().text_sha256 != cyber::core::sha256_hex(kText)) {
        return {false, "NODATA:agent-history:text-digest"};
    }

    return {true, {},
            receipt_of("agent-history", first.digest, second.digest, stats.digest,
                       rows.front().text_sha256, std::to_string(stats.interactions))};
}

/* --- RDF projection + SPARQL: KG -> quads -> N-Triples/JSON-LD -> query ---- */
ProbeOutcome probe_rdf_projection() {
    ProbeTempDir tmp("rdf");

    /* Test-only cut-wire hook, same class as CYBER_PROBE_FORCE_PASS: it can
     * only make the probe observe less, never forge a pass.
     *   disabled         -> the projection is skipped (typed absence)
     *   empty            -> an empty graph is projected (typed absence)
     *   wrong-observable -> the expected row is mutated so the assertion that
     *                       binds the query result to the fixture must fail. */
    const char* mode_env = std::getenv("CYBER_PROBE_RDF_MODE");
    const std::string mode = mode_env == nullptr ? std::string{} : std::string{mode_env};
    if (mode == "disabled") return {false, "NODATA:rdf:projection-disabled"};

    cyber::kg::HyperKG kg;
    uint32_t subject_id = 0;
    uint32_t object_id  = 0;
    if (mode != "empty") {
        cyber::kg::KgNode subject;
        subject.cid   = "probe-rdf-subject";
        subject.kind  = "function";
        subject.name  = "probe_rdf_subject";
        subject.qname = "probe::subject";
        subject.path  = "src/probe/subject.cpp";
        cyber::kg::KgNode object;
        object.cid   = "probe-rdf-object";
        object.kind  = "struct";
        object.name  = "probe_rdf_object";
        object.qname = "probe::object";
        object.path  = "src/probe/object.cpp";
        subject_id = kg.add_node(subject);
        object_id  = kg.add_node(object);
        if (subject_id == std::numeric_limits<uint32_t>::max() ||
            object_id == std::numeric_limits<uint32_t>::max()) {
            return {false, "NODATA:rdf:fixture-node"};
        }
        if (!kg.add_edge(subject_id, object_id, cyber::kg::RelationFamily::Structural,
                         "depends_on", 0, 1.0f)) {
            return {false, "NODATA:rdf:fixture-edge"};
        }
    }

    const cyber::rdf::IriMap iri;
    const std::vector<cyber::rdf::Quad> quads = cyber::rdf::export_quads(kg, iri);
    if (quads.empty()) return {false, "NODATA:rdf:empty-projection"};

    /* Persist both renderings in the probe's temp dir and read each back: a
     * string that never reached disk is not an observed artifact. */
    const std::string nt = cyber::rdf::to_ntriples(quads);
    if (nt.empty()) return {false, "NODATA:rdf:empty-ntriples"};
    const std::string jsonld = cyber::rdf::canonical_json_ld(quads);
    if (jsonld.empty()) return {false, "NODATA:rdf:empty-jsonld"};
    const std::pair<const char*, const std::string*> artifacts[] = {
        {"graph.nt", &nt}, {"graph.jsonld", &jsonld}};
    for (const auto& [name, content] : artifacts) {
        const std::filesystem::path path = tmp.path / name;
        {
            std::ofstream out(path, std::ios::binary);
            if (!out) return {false, "NODATA:rdf:artifact-write"};
            out << *content;
        }
        std::ifstream in(path, std::ios::binary);
        const std::string readback((std::istreambuf_iterator<char>(in)),
                                   std::istreambuf_iterator<char>());
        if (!in || readback != *content) return {false, "NODATA:rdf:artifact-readback"};
    }

    /* One real SPARQL query through the same projection+query entry point the
     * `cyber rdf query` CLI uses, asserting the fixture edge comes back. */
    const std::string subject_iri = iri.node_iri(subject_id, "function");
    const std::string object_iri  = iri.node_iri(object_id, "struct");
    const std::string predicate   = iri.predicate_iri(0);
    const std::string query = "SELECT ?s ?o WHERE { ?s <" + predicate + "> ?o }";
    const cyber::rdf::SparqlResult result = cyber::rdf::sparql_query_kg(kg, iri, query);
    if (!result.ok) return {false, "NODATA:rdf:sparql:" + result.error};
    if (result.rows.size() != 1) return {false, "NODATA:rdf:row-count"};
    const std::string* s_term = result.rows.front().find("s");
    const std::string* o_term = result.rows.front().find("o");
    const std::string expected_s = "<" + subject_iri + ">";
    const std::string expected_o =
        "<" + object_iri + (mode == "wrong-observable" ? ":mutant" : "") + ">";
    if (s_term == nullptr || o_term == nullptr || *s_term != expected_s ||
        *o_term != expected_o) {
        return {false, "NODATA:rdf:row-mismatch"};
    }

    return {true, {},
            receipt_of("rdf-projection", nt, jsonld, query, *s_term, *o_term)};
}

/* --- storage WAL: schema, a committed row, a Merkle-provenance append ------ */
ProbeOutcome probe_storage_wal() {
    ProbeTempDir tmp("wal");
    cyber::storage::AsyncWalWriter wal((tmp.path / "wal.db").string(), true);

    const auto inserted = wal.exec_sync(
        "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
        "VALUES('capability_probe', '1', 1);");
    if (!inserted.ok()) return {false, "NODATA:storage-wal:insert-failed"};
    wal.flush();

    int64_t readback_rows = 0;
    {
        auto reader = wal.open_reader();
        if (reader.query_int64(
                "SELECT COUNT(*) FROM daemon_state WHERE key='capability_probe';",
                readback_rows) != SQLITE_OK || readback_rows != 1) {
            return {false, "NODATA:storage-wal:readback"};
        }
    }

    cyber::storage::EventAppend event;
    event.event_id     = "probe-merkle-1";
    event.lamport_seq  = 2;
    event.event_kind   = "PROBE";
    event.payload_json = "{}";
    event.ts_ns        = 2;
    if (!wal.append_event(event).ok()) {
        return {false, "NODATA:storage-wal:merkle-append"};
    }
    const cyber::storage::MerkleVerifyResult verified = wal.verify_ledger();
    if (!verified.ok || verified.size != 1) {
        return {false, "NODATA:storage-wal:merkle-verify"};
    }
    if (wal.merkle_root().size() != 64) {
        return {false, "NODATA:storage-wal:merkle-root"};
    }
    return {true, {},
            receipt_of("storage-wal", wal.merkle_root(), std::to_string(verified.size),
                       std::to_string(readback_rows))};
}

/* --- storage PCSR: create, insert, persist, reopen (CRC-verified), BFS ------ */
ProbeOutcome probe_storage_pcsr() {
    ProbeTempDir tmp("pcsr");
    const std::string path = (tmp.path / "graph.pcsr").string();
    {
        cyber::storage::PcsrGraph graph;
        if (!graph.create(path, 8, 32)) {
            return {false, "NODATA:storage-pcsr:create"};
        }
        if (!graph.insert_edge(0, 1, 1, 0, 255) || !graph.insert_edge(1, 2, 1, 0, 255) ||
            !graph.insert_edge(0, 2, 2, 0, 255)) {
            return {false, "NODATA:storage-pcsr:insert"};
        }
        if (graph.edge_live_count() != 3) {
            return {false, "NODATA:storage-pcsr:live-count"};
        }
        if (!graph.save()) return {false, "NODATA:storage-pcsr:save"};
    }

    cyber::storage::PcsrGraph reopened;
    if (!reopened.open(path, true)) {
        return {false, "NODATA:storage-pcsr:reopen-crc"};
    }
    if (reopened.node_count() != 8 || reopened.edge_live_count() != 3) {
        return {false, "NODATA:storage-pcsr:reopen-mismatch"};
    }
    cyber::core::BumpArena arena(1u << 20);
    uint32_t reached[8] = {0};
    const uint32_t hops = reopened.bfs_k_hops(0, 2, arena, reached, 8);
    if (hops < 2) return {false, "NODATA:storage-pcsr:bfs"};
    return {true, {},
            receipt_of("storage-pcsr", std::to_string(reopened.node_count()),
                       std::to_string(reopened.edge_live_count()),
                       std::to_string(hops), bytes_of(reached, 8))};
}

/* --- control CPN FSM: fire one real transition, receipt bound --------------- */
ProbeOutcome probe_control_fsm() {
    cyber::control::CpnFsm fsm;
    if (fsm.current_place() != cyber::control::CpnPlace::BOOT) {
        return {false, "NODATA:control-fsm:initial-place"};
    }
    cyber::control::T0ReconInput in;
    in.build_green  = true;
    in.tests_green  = true;
    in.stale_leases = 0;
    in.pcsr_synced  = true;
    in.hw_probed    = true;
    in.head_sha     = "abcdef1234567890";
    const cyber::control::TransitionResult result = fsm.fire_t0_recon(in);
    if (!result.fired || result.to_place != cyber::control::CpnPlace::P1_RESEARCH ||
        result.receipt_type != "P0_RECON_RECEIPT") {
        return {false, "NODATA:control-fsm:transition"};
    }
    if (result.receipt_sha256.size() != 64) {
        return {false, "NODATA:control-fsm:no-receipt"};
    }
    return {true, {},
            receipt_of("control-fsm", result.receipt_sha256, result.receipt_type,
                       std::to_string(static_cast<int>(result.to_place)))};
}

/* --- control governor: band-1 reflex, pillar quotas, circuit breaker -------- */
ProbeOutcome probe_control_governor() {
    cyber::control::CyberneticGovernor governor;
    const cyber::control::FastReflexSample sample{205.0, 7700.0, 72.0, 5.0, 2.0};
    const cyber::control::FastReflexDecision decision = governor.evaluate_band1(sample);
    if (!decision.trigger_arena_reset_trim || decision.rss_ceiling_breached ||
        !decision.engage_quiet_hours_offload || decision.wip_cap != 10) {
        return {false, "NODATA:control-governor:band1"};
    }

    const std::vector<cyber::control::PillarQuota> pillars = {
        {"core", 0.45, 0.70}, {"tests_data", 0.20, 0.40},
        {"interfaces", 0.15, 0.30}, {"maintenance", 0.00, 0.20}};
    const auto slots = cyber::control::CyberneticGovernor::allocate_pillar_slots(10, pillars);
    if (slots.at("core") < 5 || slots.at("tests_data") < 2 || slots.at("interfaces") < 2 ||
        slots.at("maintenance") > 2) {
        return {false, "NODATA:control-governor:pillars"};
    }

    const uint64_t t0 = 1'000'000'000'000ULL;
    (void)governor.record_failure_reason("ERR_PROBE", t0);
    (void)governor.record_failure_reason("ERR_PROBE", t0 + 60'000'000'000ULL);
    const auto tripped =
        governor.record_failure_reason("ERR_PROBE", t0 + 120'000'000'000ULL);
    if (!tripped.tripped || tripped.count_in_window != 3 ||
        tripped.immunization_task_id.empty()) {
        return {false, "NODATA:control-governor:circuit-breaker"};
    }
    return {true, {},
            receipt_of("control-governor", std::to_string(decision.wip_cap),
                       std::to_string(decision.trigger_arena_reset_trim),
                       std::to_string(decision.engage_quiet_hours_offload),
                       std::to_string(slots.at("core")),
                       std::to_string(slots.at("tests_data")),
                       std::to_string(slots.at("interfaces")),
                       std::to_string(slots.at("maintenance")),
                       tripped.immunization_task_id,
                       std::to_string(tripped.count_in_window))};
}

/* --- control leases: grant, conflict, persist, renew, reap ------------------ */
ProbeOutcome probe_control_leases() {
    ProbeTempDir tmp("leases");
    cyber::storage::AsyncWalWriter wal((tmp.path / "leases.db").string(), true);
    std::string receipt;
    {
        cyber::runtime::ASTScopeLeaseManager leases(&wal);
        constexpr uint64_t t0  = 1'000'000'000ULL;
        constexpr uint64_t ttl = 500'000'000ULL;

        const auto first = leases.acquire("task_a", "src/mod.cpp::fn_a", "worker_1",
                                         cyber::runtime::LeaseMode::AST_SYMBOL_EXCL, ttl, t0);
        const auto second = leases.acquire("task_b", "src/mod.cpp::fn_b", "worker_2",
                                          cyber::runtime::LeaseMode::AST_SYMBOL_EXCL, ttl, t0);
        if (!first.granted || !second.granted) {
            return {false, "NODATA:control-leases:acquire"};
        }
        if (second.lease.fence_token <= first.lease.fence_token) {
            return {false, "NODATA:control-leases:fence-not-monotonic"};
        }
        const auto conflict =
            leases.acquire("task_c", "src/mod.cpp", "worker_3",
                           cyber::runtime::LeaseMode::WHOLE_FILE_EXCL, ttl, t0);
        if (conflict.granted || conflict.conflicting_holders.size() != 2) {
            return {false, "NODATA:control-leases:conflict"};
        }
        int64_t persisted_rows = 0;
        {
            auto reader = wal.open_reader();
            if (reader.query_int64("SELECT COUNT(*) FROM scope_leases;",
                                   persisted_rows) != SQLITE_OK ||
                persisted_rows != 2) {
                return {false, "NODATA:control-leases:not-persisted"};
            }
        }
        if (!leases.renew(first.lease.lease_id, ttl * 4ULL, t0 + 100)) {
            return {false, "NODATA:control-leases:renew"};
        }
        const cyber::runtime::ReapReport reaped = leases.reap_expired(t0 + ttl + 100);
        if (reaped.reaped_count != 1 || leases.active_lease_count() != 1) {
            return {false, "NODATA:control-leases:reap"};
        }
        if (!leases.release(first.lease.lease_id) || leases.active_lease_count() != 0) {
            return {false, "NODATA:control-leases:release"};
        }
        receipt = receipt_of("control-leases",
                             std::to_string(first.lease.fence_token),
                             std::to_string(second.lease.fence_token),
                             std::to_string(conflict.conflicting_holders.size()),
                             std::to_string(persisted_rows),
                             std::to_string(reaped.reaped_count),
                             reaped.reaped_lease_ids.empty() ? std::string{}
                                                             : reaped.reaped_lease_ids.front());
    }
    wal.flush();
    return {true, {}, receipt};
}

/* --- metrology TOST dial: an adopted gain and an unresolved wash ----------- */
ProbeOutcome probe_metrology_tost() {
    cyber::metrology::AxisSamples gain;
    gain.axis_name       = "throughput";
    gain.baseline        = {100.0, 100.2, 99.8, 100.1, 99.9, 100.0, 100.1, 99.9};
    gain.candidate       = {105.0, 105.2, 104.8, 105.1, 104.9, 105.0, 105.1, 104.9};
    gain.mde             = 2.0;
    gain.higher_is_better = true;
    gain.is_target_axis  = true;
    cyber::metrology::AxisSamples memory;
    memory.axis_name     = "rss_mib";
    memory.baseline      = {50.0, 50.1, 49.9, 50.0, 50.1, 49.9};
    memory.candidate     = {50.0, 50.1, 49.9, 50.0, 50.1, 49.9};
    memory.mde           = 2.0;
    memory.higher_is_better = false;

    const cyber::metrology::TostDecision adopted =
        cyber::metrology::evaluate_tost_dial({gain, memory}, 1.0, 0.05, 42, 2000, true);
    if (adopted.verdict != "ADOPTED" || adopted.axes.size() != 2 ||
        adopted.rule_applied.empty()) {
        return {false, "NODATA:metrology-tost:adopt"};
    }
    cyber::metrology::AxisSamples wash = gain;
    wash.candidate = {100.3, 100.5, 100.1, 100.4, 100.2, 100.3, 100.4, 100.2};
    const cyber::metrology::TostDecision unresolved =
        cyber::metrology::evaluate_tost_dial({wash}, 1.0, 0.05, 42, 2000, true);
    if (unresolved.verdict != "UNRESOLVED") {
        return {false, "NODATA:metrology-tost:unresolved"};
    }
    std::string axes;
    for (const auto& axis : adopted.axes) {
        axes += axis.axis_name + ":" + std::to_string(axis.mean_delta) + ":" +
                std::to_string(axis.ci_lo) + ":" + std::to_string(axis.ci_hi) + ";";
    }
    return {true, {},
            receipt_of("metrology-tost", adopted.verdict, unresolved.verdict,
                       adopted.rule_applied, std::to_string(adopted.axes.size()), axes)};
}

/* --- hardware detection: real CPUID/proc read on this host ------------------ */
ProbeOutcome probe_hardware_detect() {
    const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
    if (!caps.avx2) return {false, "NODATA:hardware-detect:unsupported-baseline"};
    if (caps.cache_line_bytes == 0 || caps.logical_cores == 0 || caps.page_size == 0 ||
        caps.total_ram_bytes == 0) {
        return {false, "NODATA:hardware-detect:unmeasured-field"};
    }
    const cyber::hardware::IsaRung rung = cyber::hardware::best_rung(caps);
    if (rung < cyber::hardware::IsaRung::Avx2 ||
        !cyber::hardware::rung_attested(caps, rung)) {
        return {false, "NODATA:hardware-detect:rung-not-attested"};
    }
    return {true, {},
            receipt_of("hardware-detect", std::to_string(caps.cache_line_bytes),
                       std::to_string(caps.logical_cores),
                       std::to_string(caps.page_size),
                       std::to_string(caps.total_ram_bytes),
                       std::string(cyber::hardware::isa_rung_name(rung)))};
}

/* --- resources governor: live /proc snapshot -> admission decision ---------- */
ProbeOutcome probe_resources_governor() {
    const cyber::resources::MemorySnapshot snapshot =
        cyber::resources::read_memory_snapshot();
    if (!snapshot.field_measured(cyber::resources::HwField::Rss) ||
        snapshot.rss_bytes == 0) {
        return {false, "NODATA:resources-governor:no-live-rss"};
    }
    cyber::resources::ReclaimStep step = cyber::resources::ReclaimStep::RejectNewWork;
    const cyber::resources::AdmissionVerdict admitted = cyber::resources::admit_work(
        cyber::resources::MemoryBudget{}, snapshot, 0, &step);
    if (admitted == cyber::resources::AdmissionVerdict::NoData) {
        return {false, "NODATA:resources-governor:admission-nodata"};
    }
    const cyber::resources::ResourceDecision decision = cyber::resources::decide_resources(
        cyber::resources::MemoryBudget{}, snapshot,
        cyber::resources::PressureWindow{}, cyber::resources::ThermalSnapshot{}, 0,
        nullptr, nullptr);
    if (decision.verdict == cyber::resources::AdmissionVerdict::NoData) {
        return {false, "NODATA:resources-governor:decision-nodata"};
    }
    if (cyber::resources::recommended_workers(8, cyber::resources::ThermalClass::Normal) != 8 ||
        cyber::resources::recommended_workers(8, cyber::resources::ThermalClass::Hot) != 4) {
        return {false, "NODATA:resources-governor:worker-degradation"};
    }
    return {true, {},
            receipt_of("resources-governor", std::to_string(snapshot.rss_bytes),
                       std::to_string(static_cast<int>(admitted)),
                       std::to_string(static_cast<int>(decision.verdict)),
                       std::to_string(cyber::resources::recommended_workers(
                           8, cyber::resources::ThermalClass::Normal)),
                       std::to_string(cyber::resources::recommended_workers(
                           8, cyber::resources::ThermalClass::Hot)))};
}

/* --- statistics primitives: interval, paired TOST, e-value ------------------ */
ProbeOutcome probe_statistics_primitives() {
    const cyber::stats::Interval wilson = cyber::stats::wilson_interval(30, 60);
    if (!wilson.valid || !(wilson.lo <= 0.5 && 0.5 <= wilson.hi)) {
        return {false, "NODATA:statistics:wilson"};
    }
    const double a[12] = {1.0, 2.0, 1.5, 2.5, 1.2, 2.2, 1.8, 2.8, 1.1, 2.1, 1.9, 2.9};
    /* Non-identical pairs: this runs the real Student-t path (se > 0). The
     * previous identical-input fixture short-circuited the degenerate se == 0
     * branch, so it never exercised the actual TOST computation. */
    const double b[12] = {1.02, 1.98, 1.53, 2.47, 1.18, 2.24,
                          1.76, 2.83, 1.09, 2.13, 1.87, 2.94};
    const cyber::stats::TostResult tost =
        cyber::stats::tost_paired(a, b, 12, 0.5);
    if (!tost.valid || !tost.non_inferior || tost.ci_lo == tost.ci_hi) {
        return {false, "NODATA:statistics:tost"};
    }
    /* Cut-wire: a shift far outside the margin must be rejected, so a passing
     * verdict can never be unconditional. */
    double shifted[12];
    for (uint32_t i = 0; i < 12; ++i) shifted[i] = b[i] + 10.0;
    if (cyber::stats::tost_paired(a, shifted, 12, 0.5).non_inferior) {
        return {false, "NODATA:statistics:tost-not-rejecting"};
    }
    const cyber::stats::EValue eval =
        cyber::stats::e_value_mean(a, 12, 0.0, 1.0);
    if (!std::isfinite(eval.value) || eval.value <= 0.0) {
        return {false, "NODATA:statistics:e-value"};
    }
    const uint8_t outcomes[20] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                                  1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
    const cyber::stats::SprtResult sprt =
        cyber::stats::sprt_bernoulli(outcomes, 20, 0.2, 0.6);
    if (!sprt.valid || !sprt.decided || !sprt.accept) {
        return {false, "NODATA:statistics:sprt"};
    }
    /* Cut-wire: all-failure data must not be accepted by the same test. */
    const uint8_t failures[20] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                  0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    const cyber::stats::SprtResult rejected =
        cyber::stats::sprt_bernoulli(failures, 20, 0.2, 0.6);
    if (rejected.decided && rejected.accept) {
        return {false, "NODATA:statistics:sprt-not-rejecting"};
    }
    return {true, {},
            receipt_of("statistics", std::to_string(wilson.lo), std::to_string(wilson.hi),
                       std::to_string(tost.ci_lo), std::to_string(tost.ci_hi),
                       std::to_string(eval.value), std::to_string(sprt.decided),
                       std::to_string(sprt.accept), std::to_string(rejected.accept))};
}

/* --- conversation store: turn DAG, edit, classify, reopen ------------------- */
ProbeOutcome probe_control_conversation() {
    ProbeTempDir tmp("conversation");
    const std::string db = (tmp.path / "chat.db").string();
    std::string conversation;
    std::string edited_from;
    {
        cyber::control::ConversationStore store(db);
        conversation = store.create_conversation("probe");
        if (!store.has_conversation(conversation)) {
            return {false, "NODATA:conversation:create"};
        }
        const cyber::control::Turn first = store.append_turn(
            conversation, "", cyber::control::Role::Operator, "hello", "status", {},
            cyber::control::RenderClass::NoData);
        const cyber::control::Turn second = store.append_turn(
            conversation, first.id, cyber::control::Role::Controller, "world",
            "status", {}, cyber::control::RenderClass::Fact);
        if (store.history(conversation).size() != 2) {
            return {false, "NODATA:conversation:append"};
        }
        const cyber::control::Turn edit =
            store.edit_turn(conversation, second.id, "world edited");
        if (edit.parent_id != second.id || edit.edited_from != second.id ||
            edit.text != "world edited") {
            return {false, "NODATA:conversation:edit"};
        }
        edited_from = edit.id;
        if (store.branch(conversation, edited_from).size() != 3) {
            return {false, "NODATA:conversation:branch"};
        }
        if (cyber::control::classify("status") !=
            cyber::control::Intent::Status) {
            return {false, "NODATA:conversation:classify"};
        }
    }
    {
        cyber::control::ConversationStore reopened(db);
        const auto history = reopened.history(conversation);
        if (history.size() != 3 || history.back().id != edited_from ||
            history.back().text != "world edited") {
            return {false, "NODATA:conversation:reopen"};
        }
        return {true, {},
                receipt_of("conversation", conversation, edited_from,
                           std::to_string(history.size()), history.back().text)};
    }
}

/* --- self model: assemble a model from durable sources ---------------------- */
ProbeOutcome probe_self_model() {
    ProbeTempDir tmp("self_model");
    cyber::self::Options options;
    options.harness_root = tmp.path.string();
    options.control_db   = (tmp.path / "control.db").string();
    options.goals_db     = (tmp.path / "goals.db").string();
    /* assemble() runs a self-check when no report is supplied, and the
     * self-check runs this probe: a supplied report breaks that recursion. */
    cyber::capability::SelfCheckReport supplied;
    supplied.total = 1;
    supplied.admissible = 1;
    supplied.ok = true;
    options.capabilities_report = &supplied;
    const cyber::self::SelfModel model = cyber::self::assemble(options);
    if (model.schema != "cyber.self_model.v1") {
        return {false, "NODATA:self-model:schema"};
    }
    if (model.capabilities.admissible != 1) {
        return {false, "NODATA:self-model:census"};
    }
    if (model.sha256.size() != 64 || model.generated_ns.empty()) {
        return {false, "NODATA:self-model:no-identity"};
    }
    if (model.index_status.rfind("NODATA:", 0) != 0) {
        return {false, "NODATA:self-model:index-not-typed"};
    }
    if (model.gaps.empty()) {
        return {false, "NODATA:self-model:no-derived-gaps"};
    }
    if (cyber::self::to_json(model).find("\"sha256\"") == std::string::npos) {
        return {false, "NODATA:self-model:json"};
    }
    /* Non-vacuity: the census is derived from the supplied report, not echoed
     * from a constant. A second assemble with a different report must differ. */
    cyber::capability::SelfCheckReport empty_report;
    empty_report.total = 5;
    empty_report.admissible = 0;
    empty_report.nodata = 5;
    options.capabilities_report = &empty_report;
    const cyber::self::SelfModel empty_model = cyber::self::assemble(options);
    if (empty_model.capabilities.total != 5 || empty_model.capabilities.admissible != 0 ||
        empty_model.capabilities.nodata != 5) {
        return {false, "NODATA:self-model:census-not-derived"};
    }
    if (empty_model.sha256 == model.sha256) {
        return {false, "NODATA:self-model:identity-not-derived"};
    }
    return {true, {},
            receipt_of("self-model", model.sha256, empty_model.sha256,
                       std::to_string(model.capabilities.admissible),
                       std::to_string(empty_model.capabilities.total),
                       std::to_string(empty_model.capabilities.nodata))};
}

/* --- sandbox: Landlock ABI query + composed capability classification ------ */
ProbeOutcome probe_sandbox_landlock() {
    const int abi = cyber::sandbox::query_landlock_abi_version();
    if (abi < 1) return {false, "NODATA:sandbox:landlock-unsupported"};
    const cyber::sandbox::SandboxCapability caps = cyber::sandbox::sandbox_capability();
    if (caps.landlock_fs.status == cyber::sandbox::MechanismStatus::Unsupported ||
        !caps.no_new_privs.enforced) {
        return {false, "NODATA:sandbox:capability-unavailable"};
    }
    if (caps.landlock_abi != abi) {
        return {false, "NODATA:sandbox:abi-mismatch"};
    }
    if (cyber::sandbox::validate_mount_request("overlay", "/workspace") !=
        "RED:OVERLAYFS_BANNED") {
        return {false, "NODATA:sandbox:overlayfs-not-banned"};
    }
    const cyber::sandbox::MechanismReport classified =
        cyber::sandbox::classify_mechanism("seccomp", true, false, ENOSYS, "not configured");
    if (classified.status != cyber::sandbox::MechanismStatus::Unsupported ||
        classified.enforced || classified.reason.rfind("NODATA:seccomp:", 0) != 0) {
        return {false, "NODATA:sandbox:unsupported-promoted"};
    }
    return {true, {},
            receipt_of("sandbox", std::to_string(abi),
                       std::to_string(static_cast<int>(caps.landlock_fs.status)),
                       std::to_string(caps.no_new_privs.enforced), classified.reason)};
}

/* --- fortress engines: Merkle ledger block + provider canary --------------- */
ProbeOutcome probe_fortress_engines() {
    cyber::fortress::FortressEngine engine;
    std::string err;
    if (!engine.record_block("model-x", "V1", cyber::fortress::RootCause::MODEL_SABOTAGE,
                             "probe evidence", &err)) {
        return {false, "NODATA:fortress:record-block"};
    }
    if (engine.record_block("unknown", "V1", cyber::fortress::RootCause::MODEL_SABOTAGE,
                            "probe", &err)) {
        return {false, "NODATA:fortress:unknown-model-admitted"};
    }
    if (!engine.ledger().verify_chain() || engine.ledger().entries().size() != 1) {
        return {false, "NODATA:fortress:ledger-chain"};
    }
    const cyber::fortress::CanaryMetrics healthy{"route-good", 0.92, 0.89, 0.90, 0.04};
    const cyber::fortress::CanaryMetrics degraded{"route-bad", 0.90, 0.50, 0.45, 0.38};
    const cyber::fortress::CanaryVerdict good =
        cyber::fortress::evaluate_provider_canary(healthy);
    const cyber::fortress::CanaryVerdict bad =
        cyber::fortress::evaluate_provider_canary(degraded);
    if (good.status != "HEALTHY" || good.degraded_ml_domain) {
        return {false, "NODATA:fortress:canary-healthy"};
    }
    if (bad.status != "DEGRADED_ML_DOMAIN" || !bad.degraded_ml_domain) {
        return {false, "NODATA:fortress:canary-degraded"};
    }
    const bool mining_detected =
        cyber::fortress::detect_answer_mining("git fsck --unreachable && git cat-file -p x");
    const bool benign_flagged = cyber::fortress::detect_answer_mining("git status");
    if (!mining_detected || benign_flagged) {
        return {false, "NODATA:fortress:answer-mining"};
    }
    return {true, {},
            receipt_of("fortress", std::to_string(engine.ledger().entries().size()),
                       good.status, bad.status, std::to_string(mining_detected),
                       std::to_string(benign_flagged))};
}

/* --- cognitive GNN: AVX2/scalar parity on a real graph ---------------------- */
ProbeOutcome probe_cognitive_gnn() {
    using namespace cyber::cognitive;
    CsrGraphView graph;
    graph.num_nodes = 6;
    const std::vector<std::vector<uint32_t>> adjacency = {
        {1, 2}, {3}, {3, 4}, {5}, {5}, {}};
    graph.row_offsets.assign(graph.num_nodes + 1, 0);
    for (uint32_t u = 0; u < graph.num_nodes; ++u) {
        graph.row_offsets[u + 1] =
            graph.row_offsets[u] + static_cast<uint32_t>(adjacency[u].size());
        for (const uint32_t v : adjacency[u]) {
            graph.col_indices.push_back(v);
            graph.edge_family.push_back(static_cast<uint8_t>((u + v) % kNumFamilies));
            graph.edge_dir.push_back(static_cast<uint8_t>(u & 1u));
        }
    }
    std::vector<std::array<int32_t, kLatentDim>> features(graph.num_nodes);
    for (uint32_t u = 0; u < graph.num_nodes; ++u) {
        for (uint32_t d = 0; d < kLatentDim; ++d) {
            features[u][d] = static_cast<int32_t>(((u * 7 + d * 13) % 19) - 9) * 2048;
        }
    }
    MetaGNN avx(42), scalar(42);
    const MetaGnnOutput out_avx    = avx.forward_avx2(graph, features);
    const MetaGnnOutput out_scalar = scalar.forward_scalar(graph, features);
    if (out_avx.embeddings.size() != graph.num_nodes ||
        out_avx.heads.size() != graph.num_nodes) {
        return {false, "NODATA:gnn:forward-size"};
    }
    for (uint32_t u = 0; u < graph.num_nodes; ++u) {
        if (out_avx.embeddings[u] != out_scalar.embeddings[u] ||
            out_avx.heads[u].p_seal_q16 != out_scalar.heads[u].p_seal_q16 ||
            out_avx.heads[u].blast_risk_q16 != out_scalar.heads[u].blast_risk_q16) {
            return {false, "NODATA:gnn:avx2-scalar-drift"};
        }
    }
    std::vector<int32_t> targets(graph.num_nodes, kOneQ16 / 2);
    const int64_t loss_avx    = avx.train_step_avx2(graph, features, targets, 6);
    const int64_t loss_scalar = scalar.train_step_scalar(graph, features, targets, 6);
    if (loss_avx != loss_scalar || avx.w_heads() != scalar.w_heads()) {
        return {false, "NODATA:gnn:bptt-drift"};
    }
    std::string head_values;
    for (const auto& head : out_avx.heads) {
        head_values += std::to_string(head.p_seal_q16) + ":" +
                       std::to_string(head.blast_risk_q16) + ";";
    }
    return {true, {},
            receipt_of("gnn", std::to_string(loss_avx),
                       bytes_of(avx.w_heads().data(), avx.w_heads().size()),
                       bytes_of(out_avx.embeddings.data(), out_avx.embeddings.size()),
                       head_values)};
}

/* --- 12-D substrate: FWHT involution, AVX2 parity, 12-D index round-trip --- */
ProbeOutcome probe_cognitive_substrate12d() {
    using namespace cyber::substrate;
    std::vector<int32_t> base(kCubeSize);
    for (uint32_t i = 0; i < kCubeSize; ++i) {
        base[i] = static_cast<int32_t>((i * 37u) % 31u) - 15;
    }
    std::vector<int32_t> scalar = base;
    std::vector<int32_t> avx    = base;
    fwht4096_scalar(scalar.data());
    fwht4096_avx2(avx.data());
    if (scalar != avx) return {false, "NODATA:substrate12d:avx2-scalar-drift"};
    fwht4096_scalar(scalar.data());
    for (uint32_t i = 0; i < kCubeSize; ++i) {
        if (scalar[i] != static_cast<int32_t>(kCubeSize) * base[i]) {
            return {false, "NODATA:substrate12d:involution"};
        }
    }
    uint8_t coords[kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) coords[i] = static_cast<uint8_t>(i * 2u + 1u);
    uint8_t decoded[kAxes] = {0};
    unpack_12d(pack_12d(coords), decoded);
    for (uint32_t i = 0; i < kAxes; ++i) {
        if (decoded[i] != coords[i]) return {false, "NODATA:substrate12d:pack"};
    }
    const uint64_t hilbert = hilbert_encode(coords);
    hilbert_decode(hilbert, decoded);
    for (uint32_t i = 0; i < kAxes; ++i) {
        if (decoded[i] != coords[i]) return {false, "NODATA:substrate12d:hilbert"};
    }
    return {true, {},
            receipt_of("substrate12d",
                       bytes_of(scalar.data(), scalar.size()),
                       bytes_of(avx.data(), avx.size()),
                       std::to_string(hilbert),
                       std::to_string(pack_12d(coords)))};
}

/* --- Plan 13 SDM/Hopfield matched-control production seam --------------- *
 * REQ-A13-03 / REQ-A13-04: run the real equal-byte model-lab harnesses from
 * the shipped self-check probe path. These probes prove the control harness
 * executes and enforces its typed NODATA/RED cut-wires; they never promote an
 * advantage claim.  Both mechanisms are RETIRED by their evidence (SDM ties
 * within the SESOI, Hopfield is RED free-lunch at equal KV bytes): the probe
 * also drives the production selector, which must route episodic retrieval to
 * the IVF/HNSW-like control and KV eviction to LRU/H2O and must turn a forced
 * retired mechanism into the matching CW_A13_ cut-wire.  Retirement is bound
 * into the capability receipt. */
ProbeOutcome probe_cognitive_sdm_equal_byte_control() {
    using namespace cyber::modellab;
    SdmControlConfig cfg;
    cfg.address_bits = 32;
    cfg.data_bits = 8;
    cfg.locations = 8;
    cfg.hamming_radius = 32;
    cfg.stored_patterns = 1;
    cfg.trials = 8;
    cfg.noise_flips = 0;
    cfg.seed = 0x13A13D3DULL;
    cfg.control_lists = 4;
    cfg.control_nprobe = 2;
    cfg.sesoi = 0.02;
    cfg.alpha = 0.05;
    cfg.min_samples = 8;

    const SdmControlResult matched = evaluate_sdm_against_control(cfg);
    if (!matched.evaluated || !matched.bytes_matched ||
        matched.sdm_bytes == 0 || matched.control_bytes != matched.sdm_bytes ||
        matched.cutwire_red || matched.advantage_claimed ||
        !matched.all_finite || !matched.tost.valid ||
        matched.claim_tag != kPlan13EpistemicTag ||
        matched.verdict != "TIE_WITHIN_SESOI") {
        return {false, "NODATA:plan13-sdm:matched-control-not-proven"};
    }
    if (matched.sdm_bytes <= 1) {
        return {false, "NODATA:plan13-sdm:decoy-budget-unavailable"};
    }

    /* Retirement is part of the production decision, not a comment: the
     * matched tie disables SDM for episodic retrieval and the only admissible
     * route is the IVF/HNSW-like control.  Forcing the retired mechanism is
     * the CW_A13_TOST_UNGATED cut-wire and selects nothing. */
    const Plan13Retirement retirement = plan13_retirement(Plan13Mechanism::Sdm);
    if (retirement.state != Plan13MechanismState::Retired ||
        retirement.production_enabled || retirement.advantage_allowed ||
        plan13_mechanism_enabled(Plan13Mechanism::Sdm) ||
        std::string(retirement.verdict) != matched.verdict) {
        return {false, "NODATA:plan13-sdm:retirement-not-bound"};
    }
    const Plan13MemorySelection retired_route = plan13_select_memory_backend(
        Plan13MemoryUse::EpisodicRetrieval, Plan13MemoryBackend::Sdm);
    if (!retired_route.retired || retired_route.frontier_selected ||
        retired_route.advantage_claimed || retired_route.cutwire_red ||
        retired_route.selected != Plan13MemoryBackend::IvfHnsw ||
        retired_route.verdict != "RETIRED" ||
        retired_route.disable_flag != retirement.disable_flag) {
        return {false, "NODATA:plan13-sdm:retirement-route-not-enforced"};
    }
    const Plan13MemorySelection forced_route = plan13_select_memory_backend(
        Plan13MemoryUse::EpisodicRetrieval, Plan13MemoryBackend::Sdm, true);
    if (!forced_route.cutwire_red || forced_route.advantage_claimed ||
        forced_route.frontier_selected ||
        forced_route.selected != Plan13MemoryBackend::None ||
        forced_route.verdict != "RED:CW_A13_TOST_UNGATED") {
        return {false, "NODATA:plan13-sdm:retirement-cutwire-not-armed"};
    }

    SdmControlConfig decoy = cfg;
    decoy.control_byte_budget = matched.sdm_bytes - 1;
    const SdmControlResult red = evaluate_sdm_against_control(decoy);
    if (red.verdict != kPlan13RedSdmBytesUnmatched || !red.cutwire_red ||
        red.bytes_matched || red.advantage_claimed || red.evaluated) {
        return {false, "NODATA:plan13-sdm:bytes-cutwire-not-armed"};
    }
    SdmControlConfig not_run_cfg = cfg;
    not_run_cfg.control_enabled = false;
    const SdmControlResult not_run = evaluate_sdm_against_control(not_run_cfg);
    if (not_run.verdict != kPlan13NoDataControlNotRun || not_run.evaluated ||
        not_run.advantage_claimed || not_run.cutwire_red) {
        return {false, "NODATA:plan13-sdm:control-not-run-not-typed"};
    }
    return {true, {},
            receipt_of("probe:plan13-sdm-equal-bytes", matched.verdict,
                       std::to_string(matched.sdm_bytes),
                       std::to_string(matched.sdm_hits),
                       std::to_string(matched.total_probes),
                       std::to_string(matched.tost.ci_lo),
                       std::to_string(matched.tost.ci_hi),
                       std::to_string(matched.tost.non_inferior),
                       red.verdict, not_run.verdict, matched.claim_tag,
                       plan13_mechanism_name(retirement.mechanism),
                       plan13_mechanism_state_name(retirement.state),
                       std::to_string(retirement.production_enabled),
                       std::to_string(retirement.advantage_allowed),
                       retirement.disable_flag,
                       plan13_memory_use_name(retired_route.use),
                       plan13_memory_backend_name(retired_route.selected),
                       retired_route.verdict, forced_route.verdict)};
}

ProbeOutcome probe_cognitive_hopfield_equal_kv_control() {
    using namespace cyber::modellab;
    HopfieldControlConfig cfg;
    cfg.key_dim = 8;
    cfg.pattern_slots = 16;
    cfg.stream_length = 8;
    cfg.distinct_items = 8;
    cfg.queries = 16;
    cfg.query_noise = 0.0;
    cfg.beta = 8.0f;
    cfg.hopfield_min_prob = 0.5f;
    cfg.control_min_cosine = 0.5f;
    cfg.seed = 0x13A13F1EULL;
    cfg.sesoi = 0.02;
    cfg.alpha = 0.05;
    cfg.min_samples = 8;

    const HopfieldControlResult matched = evaluate_hopfield_against_controls(cfg);
    if (!matched.evaluated || !matched.bytes_matched ||
        matched.hopfield_bytes == 0 ||
        matched.lru_bytes != matched.hopfield_bytes ||
        matched.h2o_bytes != matched.hopfield_bytes ||
        !matched.cutwire_red || !matched.retire_recommended ||
        matched.advantage_claimed || !matched.all_finite ||
        matched.claim_tag != kPlan13EpistemicTag ||
        matched.verdict != kPlan13RedHopfieldFreeLunch) {
        return {false, "NODATA:plan13-hopfield:matched-control-not-proven"};
    }
    if (matched.hopfield_bytes <= 1) {
        return {false, "NODATA:plan13-hopfield:decoy-budget-unavailable"};
    }

    /* Retirement is part of the production decision, not a comment: the RED
     * free-lunch control disables Hopfield for KV eviction and the only
     * admissible route is LRU/H2O.  Forcing the retired mechanism is
     * CW_A13_HOPFIELD_FREE_LUNCH and selects nothing. */
    const Plan13Retirement retirement =
        plan13_retirement(Plan13Mechanism::Hopfield);
    if (retirement.state != Plan13MechanismState::Retired ||
        retirement.production_enabled || retirement.advantage_allowed ||
        plan13_mechanism_enabled(Plan13Mechanism::Hopfield) ||
        std::string(retirement.verdict) != matched.verdict) {
        return {false, "NODATA:plan13-hopfield:retirement-not-bound"};
    }
    const Plan13MemorySelection retired_route = plan13_select_memory_backend(
        Plan13MemoryUse::KvEviction, Plan13MemoryBackend::Hopfield);
    if (!retired_route.retired || retired_route.frontier_selected ||
        retired_route.advantage_claimed || retired_route.cutwire_red ||
        retired_route.selected != Plan13MemoryBackend::Lru ||
        retired_route.verdict != "RETIRED" ||
        retired_route.disable_flag != retirement.disable_flag) {
        return {false, "NODATA:plan13-hopfield:retirement-route-not-enforced"};
    }
    const Plan13MemorySelection forced_route = plan13_select_memory_backend(
        Plan13MemoryUse::KvEviction, Plan13MemoryBackend::Hopfield, true);
    if (!forced_route.cutwire_red || forced_route.advantage_claimed ||
        forced_route.frontier_selected ||
        forced_route.selected != Plan13MemoryBackend::None ||
        forced_route.verdict != kPlan13RedHopfieldFreeLunch) {
        return {false, "NODATA:plan13-hopfield:retirement-cutwire-not-armed"};
    }

    HopfieldControlConfig decoy = cfg;
    decoy.control_byte_budget = matched.hopfield_bytes - 1;
    const HopfieldControlResult red = evaluate_hopfield_against_controls(decoy);
    if (red.verdict != kPlan13RedHopfieldFreeLunch || !red.cutwire_red ||
        !red.retire_recommended || red.bytes_matched ||
        red.advantage_claimed || red.evaluated) {
        return {false, "NODATA:plan13-hopfield:kv-bytes-cutwire-not-armed"};
    }
    HopfieldControlConfig not_run_cfg = cfg;
    not_run_cfg.control_enabled = false;
    const HopfieldControlResult not_run =
        evaluate_hopfield_against_controls(not_run_cfg);
    if (not_run.verdict != kPlan13NoDataControlNotRun || not_run.evaluated ||
        not_run.advantage_claimed || not_run.cutwire_red) {
        return {false, "NODATA:plan13-hopfield:control-not-run-not-typed"};
    }
    return {true, {},
            receipt_of("probe:plan13-hopfield-equal-kv-bytes", matched.verdict,
                       matched.reason, std::to_string(matched.hopfield_bytes),
                       std::to_string(matched.hopfield_hits),
                       std::to_string(matched.total_queries),
                       std::to_string(matched.tost_vs_lru.ci_lo),
                       std::to_string(matched.tost_vs_lru.ci_hi),
                       std::to_string(matched.tost_vs_h2o.ci_lo),
                       std::to_string(matched.tost_vs_h2o.ci_hi),
                       std::to_string(matched.retire_recommended),
                       red.verdict, not_run.verdict, matched.claim_tag,
                       plan13_mechanism_name(retirement.mechanism),
                       plan13_mechanism_state_name(retirement.state),
                       std::to_string(retirement.production_enabled),
                       std::to_string(retirement.advantage_allowed),
                       retirement.disable_flag,
                       plan13_memory_use_name(retired_route.use),
                       plan13_memory_backend_name(retired_route.selected),
                       retired_route.verdict, forced_route.verdict)};
}

/* --- workspace secret scan / indexer dispatch (E19) --------------------- *
 * Each probe returns a 64-hex receipt only when the shipped temp-ledger
 * workspace index ran and observed the span-only secret scan (or the real
 * AVX2 indexer dispatch); otherwise it fails closed with a typed NODATA. */
ProbeOutcome workspace_probe_outcome(const cyber::workspace::WorkspaceProbeResult& result,
                                     const char* module) {
    if (!result.proved) {
        std::string reason = result.state;
        if (reason.empty()) {
            return {false, "NODATA:" + std::string(module) + ":not-proved"};
        }
        if (reason.rfind("NODATA:", 0) != 0 && reason.rfind("FAIL:", 0) != 0) {
            reason = "NODATA:" + std::string(module) + ":" + reason;
        }
        return {false, reason};
    }
    if (!is_receipt(result.receipt_sha256)) {
        return {false, "NODATA:" + std::string(module) + ":no-evidence-receipt"};
    }
    return {true, {}, result.receipt_sha256};
}

ProbeOutcome probe_workspace_secret_scan() {
    return workspace_probe_outcome(cyber::workspace::workspace_secret_scan_probe(),
                                   "workspace-secret-scan");
}

ProbeOutcome probe_workspace_index_dispatch() {
    return workspace_probe_outcome(cyber::workspace::workspace_dispatch_probe(),
                                   "workspace-index-dispatch");
}

/* --- MCP server: drive the shipped stdio session and bind a receipt ------ *
 * surface.mcp_server is a Behaviour capability, not a binary name: the shipped
 * server is spawned with an explicit --repo (so the catalog cannot depend on
 * the caller's cwd), answered over stdio (initialize, tools/list, one
 * tools/call), and every response is parsed as JSON-RPC before a receipt is
 * bound to the exact captured bytes. A missing or broken server is typed
 * absence, never a bool pass. */

/* Directory of the running binary; the build tree (and any private per-lane
 * build dir) holds the sibling surfaces. */
std::filesystem::path probe_exe_dir() {
    std::error_code ec;
    const std::filesystem::path self = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec) return std::filesystem::current_path(ec);
    return self.parent_path();
}

/* The harness root is the directory carrying the source tree; the build tree
 * lives underneath it. Resolved from the binary, not from the cwd. */
std::filesystem::path probe_harness_root(const std::filesystem::path& exe_dir) {
    std::error_code ec;
    for (std::filesystem::path p = exe_dir; !p.empty(); p = p.parent_path()) {
        if (std::filesystem::exists(p / "include/cyber/capability.hpp", ec)) return p;
        if (p == p.root_path()) break;
    }
    const std::filesystem::path cwd = std::filesystem::current_path(ec);
    if (!ec && std::filesystem::exists(cwd / "include/cyber/capability.hpp", ec)) return cwd;
    return exe_dir.parent_path();
}

bool is_executable_file(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) return false;
    const std::filesystem::perms perms = std::filesystem::status(path, ec).permissions();
    return (perms & std::filesystem::perms::owner_exec) != std::filesystem::perms::none;
}

std::string shell_quote(const std::string& value) {
    std::string out = "'";
    for (const char c : value) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

bool read_probe_file(const std::filesystem::path& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

/* Scratch dir for the driven session; preserved on request so a test can
 * re-hash the very exchange the receipt covers. */
struct McpProbeScratch {
    std::filesystem::path path;
    bool keep = false;

    McpProbeScratch()
        : path(std::filesystem::path("/tmp/opencode") /
               ("cap_probe_mcp_" + std::to_string(::getpid()))) {}
    ~McpProbeScratch() {
        if (keep) return;
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    McpProbeScratch(const McpProbeScratch&) = delete;
    McpProbeScratch& operator=(const McpProbeScratch&) = delete;
};

/* A test-only cut-wire (same class as CYBER_PROBE_RDF_MODE) that can only
 * make the probe observe less: a set mode is authoritative and the surface
 * callback may not re-add evidence it removed. */
bool mcp_cut_wire_active() {
    const char* mode = std::getenv("CYBER_PROBE_MCP_MODE");
    return mode != nullptr && mode[0] != '\0' && std::string_view{mode} != "real";
}

ProbeOutcome probe_mcp_server() {
    const char* mode_env = std::getenv("CYBER_PROBE_MCP_MODE");
    const std::string mode = mode_env == nullptr ? std::string{} : std::string{mode_env};
    if (!mode.empty() && mode != "real" && mode != "no-server" &&
        mode != "broken-server" && mode != "garbage-server") {
        return {false, "NODATA:mcp:unknown-cut-wire"};
    }

    std::error_code ec;
    const std::filesystem::path exe_dir = probe_exe_dir();
    const std::filesystem::path root    = probe_harness_root(exe_dir);

    McpProbeScratch scratch;
    if (const char* keep_env = std::getenv("CYBER_PROBE_MCP_SCRATCH");
        keep_env != nullptr && keep_env[0] != '\0') {
        scratch.path = keep_env;
        scratch.keep = true;
    }
    std::filesystem::remove_all(scratch.path, ec);
    std::filesystem::create_directories(scratch.path, ec);
    if (ec) return {false, "NODATA:mcp:scratch"};

    /* The probe proves the stdio protocol surface (initialize + tools/list +
     * tools/call), not the KG index of any particular tree.  Driving it against
     * the whole harness root made every self-check rebuild the live lattice
     * over the repository (SHA-256 of every file) before answering, which is
     * seconds of unrelated work per probe.  A hermetic empty repo keeps the
     * server's real startup path (catalog resolution, client root, tool
     * dispatch) while the exchange stays the thing observed. */
    const std::filesystem::path probe_repo = scratch.path / "repo";
    std::filesystem::create_directories(probe_repo, ec);
    if (ec) return {false, "NODATA:mcp:scratch"};

    std::filesystem::path server;
    if (mode == "broken-server") {
        /* A regular, non-executable file: the invocation cannot start. */
        server = scratch.path / "not-a-server";
        std::ofstream(server) << "this is not an executable MCP server\n";
    } else if (mode == "garbage-server") {
        /* An executable that answers with non-JSON: the parser must refuse. */
        server = scratch.path / "garbage-server";
        {
            std::ofstream out(server);
            out << "#!/bin/sh\necho 'this is not JSON-RPC'\n";
        }
        std::filesystem::permissions(server, std::filesystem::perms::owner_all, ec);
    } else if (mode != "no-server") {
        for (const std::filesystem::path& candidate :
             {exe_dir / "cyber-mcp", root / "build" / "cyber-mcp"}) {
            if (is_executable_file(candidate)) {
                server = candidate;
                break;
            }
        }
    }
    if (server.empty()) return {false, "NODATA:mcp:server-missing"};

    const std::filesystem::path requests  = scratch.path / "requests.jsonl";
    const std::filesystem::path responses = scratch.path / "responses.jsonl";
    const std::filesystem::path errors    = scratch.path / "stderr.txt";
    const std::string body =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{"
        "\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},"
        "\"clientInfo\":{\"name\":\"cyber-capability-probe\",\"version\":\"2.0.0\"}}}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{"
        "\"name\":\"harness_status\",\"arguments\":{}}}\n";
    {
        std::ofstream out(requests, std::ios::binary | std::ios::trunc);
        out << body;
        if (!out) return {false, "NODATA:mcp:request-write"};
    }

    /* Hermetic child: per-client state and observation sources live in the
     * scratch dir, never in the operator's real client root or a live ring. */
    const std::string command =
        "CYBER_MCP_CLIENT_ROOT=" + shell_quote((scratch.path / "clients").string()) +
        " CYBER_MCP_RING_PATH=" + shell_quote((scratch.path / "absent.shm").string()) +
        " CYBER_MCP_DAEMON_DB=" + shell_quote((scratch.path / "absent.db").string()) +
        " " + shell_quote(server.string()) +
        " --repo " + shell_quote(probe_repo.string()) +
        " < " + shell_quote(requests.string()) +
        " > " + shell_quote(responses.string()) +
        " 2> " + shell_quote(errors.string());
    const int rc = std::system(command.c_str());
    if (rc == -1) return {false, "NODATA:mcp:spawn-failed"};
    if (!WIFEXITED(rc)) {
        return {false, "NODATA:mcp:signal-" +
                           std::to_string(WIFSIGNALED(rc) ? WTERMSIG(rc) : 0)};
    }
    if (WEXITSTATUS(rc) != 0) {
        return {false, "NODATA:mcp:exit-" + std::to_string(WEXITSTATUS(rc))};
    }

    std::string captured;
    if (!read_probe_file(responses, captured) || captured.empty()) {
        return {false, "NODATA:mcp:no-response"};
    }

    /* Parse every response as JSON-RPC before anything is claimed. */
    bool saw_initialize = false;
    bool saw_tools      = false;
    bool saw_call       = false;
    size_t pos = 0;
    while (pos < captured.size()) {
        const size_t nl = captured.find('\n', pos);
        const std::string line =
            captured.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
        pos = nl == std::string::npos ? captured.size() : nl + 1;
        if (line.find_first_not_of(" \t\r") == std::string::npos) continue;

        const cyber::json::ParseResult parsed = cyber::json::parse(line);
        if (!parsed.ok) return {false, "NODATA:mcp:malformed-response"};
        const cyber::json::Value& message = parsed.value;
        if (message.kind != cyber::json::Value::Kind::Object) {
            return {false, "NODATA:mcp:response-not-object"};
        }
        const cyber::json::Value* id = message.find("id");
        if (id == nullptr || id->kind != cyber::json::Value::Kind::Number) {
            return {false, "NODATA:mcp:response-without-id"};
        }
        const std::string& which = id->literal;
        if (message.find("error") != nullptr) {
            return {false, "NODATA:mcp:error-response-" + which};
        }
        const cyber::json::Value* result = message.find("result");
        if (result == nullptr || result->kind != cyber::json::Value::Kind::Object) {
            return {false, "NODATA:mcp:response-without-result-" + which};
        }
        if (which == "1") {
            const cyber::json::Value* protocol = result->find("protocolVersion");
            const cyber::json::Value* info     = result->find("serverInfo");
            if (protocol == nullptr || protocol->kind != cyber::json::Value::Kind::String ||
                protocol->text.empty()) {
                return {false, "NODATA:mcp:initialize-malformed"};
            }
            if (info == nullptr || info->kind != cyber::json::Value::Kind::Object) {
                return {false, "NODATA:mcp:initialize-malformed"};
            }
            saw_initialize = true;
        } else if (which == "2") {
            const cyber::json::Value* tools = result->find("tools");
            if (tools == nullptr || tools->kind != cyber::json::Value::Kind::Array) {
                return {false, "NODATA:mcp:tools-list-malformed"};
            }
            bool advertises_status = false;
            for (const cyber::json::Value& tool : tools->items) {
                const cyber::json::Value* name = tool.find("name");
                if (name != nullptr && name->kind == cyber::json::Value::Kind::String &&
                    name->text == "harness_status") {
                    advertises_status = true;
                }
            }
            if (!advertises_status) {
                return {false, "NODATA:mcp:harness-status-not-advertised"};
            }
            saw_tools = true;
        } else if (which == "3") {
            const cyber::json::Value* is_error = result->find("isError");
            if (is_error != nullptr && is_error->kind == cyber::json::Value::Kind::Bool &&
                is_error->boolean) {
                return {false, "NODATA:mcp:tool-call-error"};
            }
            const cyber::json::Value* content = result->find("content");
            if (content == nullptr || content->kind != cyber::json::Value::Kind::Array ||
                content->items.empty()) {
                return {false, "NODATA:mcp:tool-call-empty"};
            }
            saw_call = true;
        } else {
            return {false, "NODATA:mcp:unexpected-response-" + which};
        }
    }
    if (!saw_initialize) return {false, "NODATA:mcp:no-initialize-response"};
    if (!saw_tools) return {false, "NODATA:mcp:no-tools-list-response"};
    if (!saw_call) return {false, "NODATA:mcp:no-tool-call-response"};

    /* The receipt is the digest of the exact bytes observed on the wire. */
    return {true, {}, cyber::core::sha256_hex(captured)};
}

/* Built-in behaviour probe dispatch, keyed by capability id. These run the
 * real subsystem (construct + one real operation) inside the shipped library;
 * they are not symbol-table lookups. */
ProbeOutcome builtin_behaviour_probe(const std::string& id) {
    if (id == "memory.context_epoch")          return probe_context_epoch();
    if (id == "cognitive.hnsw_index")          return probe_hnsw();
    if (id == "metrology.bottleneck_diagnosis") return probe_bottleneck();
    if (id == "control.hypothesis_tournament") return probe_tournament();
    if (id == "control.taste_profile")         return probe_taste();
    if (id == "kg.patch_engine")               return probe_patch_engine();
    if (id == "kg.agent_history_ingest")       return probe_agent_history();
    if (id == "kg.rdf_projection")             return probe_rdf_projection();
    if (id == "storage.wal")                   return probe_storage_wal();
    if (id == "storage.pcsr")                  return probe_storage_pcsr();
    if (id == "control.fsm")                   return probe_control_fsm();
    if (id == "control.governor")              return probe_control_governor();
    if (id == "control.leases")                return probe_control_leases();
    if (id == "metrology.tost")                return probe_metrology_tost();
    if (id == "hardware.detect")               return probe_hardware_detect();
    if (id == "resources.governor")            return probe_resources_governor();
    if (id == "statistics.primitives")         return probe_statistics_primitives();
    if (id == "control.conversation")          return probe_control_conversation();
    if (id == "self.model")                    return probe_self_model();
    if (id == "sandbox.landlock")              return probe_sandbox_landlock();
    if (id == "fortress.engines")              return probe_fortress_engines();
    if (id == "cognitive.gnn")                return probe_cognitive_gnn();
    if (id == "cognitive.substrate12d")        return probe_cognitive_substrate12d();
    if (id == "cognitive.sdm_equal_byte_control")
        return probe_cognitive_sdm_equal_byte_control();
    if (id == "cognitive.hopfield_equal_kv_control")
        return probe_cognitive_hopfield_equal_kv_control();
    if (id == "workspace.secret_scan")         return probe_workspace_secret_scan();
    if (id == "workspace.index_dispatch")      return probe_workspace_index_dispatch();
    if (id == "surface.mcp_server")            return probe_mcp_server();
    return {false, "NODATA:no-builtin-probe"};
}

/* A probe is untrusted code: an exception is a typed absence, never a crash. */
template <typename Fn>
bool invoke_bool(Fn&& fn) noexcept {
    try {
        return fn();
    } catch (...) {
        return false;
    }
}

template <typename Fn>
ProbeOutcome invoke_outcome(Fn&& fn) noexcept {
    try {
        return fn();
    } catch (...) {
        return ProbeOutcome{false, "NODATA:probe-threw"};
    }
}

template <typename Fn>
std::string invoke_string(Fn&& fn) noexcept {
    try {
        return fn();
    } catch (...) {
        return {};
    }
}

/* Process-local evidence from the shipped code paths. These are runtime flags,
 * never symbol-table lookups. A fresh self-check process sees Declared. */
CapState runtime_call_path_evidence(const std::string& id) {
    if (id == "cognitive.substrate12d") {
        return substrate_runtime_state() == SubstrateRuntimeState::Exercised
                   ? CapState::Exercised
                   : CapState::Declared;
    }
    if (id == "surface.self_check") {
        return g_self_check_ran.load(std::memory_order_acquire) ? CapState::Exercised
                                                                : CapState::Declared;
    }
    return CapState::Declared;
}

/* Receipt bound to a runtime call-path observation. For surface.self_check it
 * is the SHA-256 of the exact capability manifest the check executed over;
 * empty when the path ran without a persisted artifact. */
std::string runtime_call_path_receipt(const std::string& id) {
    if (id == "surface.self_check") {
        std::lock_guard<std::mutex> lock(g_self_check_receipt_mu);
        return g_self_check_receipt;
    }
    return runtime_receipt_for(id);
}

CapState runtime_canary_evidence(const std::string& id) {
    if (id.rfind("ctl.autonomous_pipeline", 0) == 0) {
        switch (pipeline_runtime_state()) {
            case PipelineRuntimeState::Absent:          return CapState::Declared;
            case PipelineRuntimeState::CallPathPresent: return CapState::Reachable;
            case PipelineRuntimeState::Exercised:       return CapState::Exercised;
            case PipelineRuntimeState::Observed:        return CapState::Observed;
        }
        return CapState::Declared;
    }
    if (id == "kg.transfer_ledger") {
        switch (transfer_runtime_state()) {
            case TransferRuntimeState::Absent:    return CapState::Declared;
            case TransferRuntimeState::Exercised: return CapState::Exercised;
            case TransferRuntimeState::Observed:  return CapState::Observed;
        }
        return CapState::Declared;
    }
    if (id == "upgrade.self") {
        switch (upgrade_runtime_state()) {
            case UpgradeRuntimeState::Absent:    return CapState::Declared;
            case UpgradeRuntimeState::Exercised: return CapState::Exercised;
            case UpgradeRuntimeState::Observed:  return CapState::Observed;
        }
        return CapState::Declared;
    }
    if (id == "cognitive.generative_discovery") {
        switch (generative_discovery_runtime_state()) {
            case GenerativeRuntimeState::Absent:    return CapState::Declared;
            case GenerativeRuntimeState::Exercised: return CapState::Exercised;
            case GenerativeRuntimeState::Observed:  return CapState::Observed;
        }
        return CapState::Declared;
    }
    switch (frontier_canary_state(id)) {
        case FrontierCanaryState::Absent:    return CapState::Declared;
        case FrontierCanaryState::Exercised: return CapState::Exercised;
        case FrontierCanaryState::Observed:  return CapState::Observed;
    }
    return CapState::Declared;
}

bool is_mcp_surface(const std::string& id) {
    return id == "surface.mcp_server" || id.rfind("mcp.", 0) == 0 ||
           id.rfind("surface.mcp_tool", 0) == 0;
}

/* Evidence from one probe. `receipt` is the 64-hex digest of the observed
 * post-state when the probe produced one; `runtime` marks process-local
 * evidence recorded by a shipped code path (receipt-backed by its recorder,
 * not by a bool callback). */
struct Evidence {
    CapState    state = CapState::Declared;
    std::string receipt;
    bool        runtime = false;
    std::string rejection; /* typed reason when a receipt was present but refused */

    Evidence() = default;
    Evidence(CapState state_in, std::string receipt_in, bool runtime_in,
             std::string rejection_in = {})
        : state(state_in), receipt(std::move(receipt_in)), runtime(runtime_in),
          rejection(std::move(rejection_in)) {}
};

bool has_admissible_receipt(const Evidence& evidence) {
    /* Process-local runtime evidence is not exempt: a state without the
     * receipt of the artifact it persisted is typed absence, never admissible. */
    return is_receipt(evidence.receipt);
}

/* Turn a receipt-returning probe result into evidence: a valid 64-hex receipt
 * binds the state, anything else is a typed refusal (never a silent pass). */
Evidence receipt_evidence(CapState state, const std::string& receipt) {
    if (is_receipt(receipt)) return Evidence{state, receipt, false, {}};
    return Evidence{CapState::Declared, {}, false, receipt_rejection(receipt)};
}

/* Test-only mutant hook: CYBER_PROBE_FORCE_PASS=<capability id> makes exactly
 * that one probe report a pass with NO receipt, modelling a vacuous probe. It
 * can only ever downgrade evidence (a receipt-less pass is never admissible),
 * so it is safe to leave compiled in; tests set it to prove the cut-wire. */
std::string forced_pass_id() {
    const char* value = std::getenv("CYBER_PROBE_FORCE_PASS");
    return value == nullptr ? std::string{} : std::string{value};
}

/* The highest state a capability's declared probe can actually prove, plus the
 * receipt that binds it to the observed post-state. */
Evidence probe_evidence(const Capability& cap, const SelfCheckProbes& probes) {
    if (cap.id == forced_pass_id()) return {CapState::Exercised, {}, false};
    switch (cap.probe) {
        case ProbeKind::EntryPoint:
            if (!probes.entry_point_live) return {};
            return invoke_bool([&] { return probes.entry_point_live(cap.entry_point); })
                       ? Evidence{CapState::Reachable, {}, false}
                       : Evidence{};
        case ProbeKind::CallPath: {
            const CapState runtime = runtime_call_path_evidence(cap.id);
            if (runtime != CapState::Declared) {
                return {runtime, runtime_call_path_receipt(cap.id), true};
            }
            if (probes.call_path_evidence) {
                const std::string receipt =
                    invoke_string([&] { return probes.call_path_evidence(cap.id); });
                return receipt_evidence(CapState::Exercised, receipt);
            }
            if (!probes.call_path) return {};
            return invoke_bool([&] { return probes.call_path(cap.id); })
                       ? Evidence{CapState::Exercised, {}, false}
                       : Evidence{};
        }
        case ProbeKind::Canary: {
            const CapState runtime = runtime_canary_evidence(cap.id);
            if (runtime != CapState::Declared) {
                return {runtime, runtime_canary_receipt(cap.id), true};
            }
            if (probes.canary_evidence) {
                const std::string receipt =
                    invoke_string([&] { return probes.canary_evidence(cap.id); });
                return receipt_evidence(CapState::Observed, receipt);
            }
            if (!probes.canary) return {};
            if (!invoke_bool([&] { return probes.canary(cap.id); })) return {};
            /* The callback may have recorded receipt-backed runtime evidence as
             * a side effect of running the shipped path; prefer it. */
            const CapState after = runtime_canary_evidence(cap.id);
            if (after != CapState::Declared) {
                return {after, runtime_canary_receipt(cap.id), true};
            }
            return {CapState::Observed, {}, false};
        }
        case ProbeKind::Behaviour:
            if (is_mcp_surface(cap.id)) {
                /* The shipped stdio server is driven by the in-library probe
                 * first (initialize + tools/list + tools/call with an explicit
                 * --repo), so the MCP surface is proved by the exchange
                 * receipt rather than by a callback's bool. */
                const ProbeOutcome outcome =
                    invoke_outcome([&] { return builtin_behaviour_probe(cap.id); });
                if (outcome.proved) {
                    if (!is_receipt(outcome.evidence_sha256)) {
                        return {CapState::Declared, "NODATA:no-evidence-receipt", false};
                    }
                    return {CapState::Exercised, outcome.evidence_sha256, false};
                }
                /* The surface callback is consulted only when no cut-wire is
                 * active: a test-only cut-wire may remove evidence, never have
                 * it re-added by a callback. */
                Evidence callback_evidence;
                if (!mcp_cut_wire_active()) {
                    if (probes.mcp_tool_evidence) {
                        const std::string receipt = invoke_string(
                            [&] { return probes.mcp_tool_evidence(cap.entry_point); });
                        callback_evidence = receipt_evidence(CapState::Exercised, receipt);
                        if (callback_evidence.state == CapState::Exercised) {
                            return callback_evidence;
                        }
                    } else if (probes.mcp_tool_executes &&
                               invoke_bool(
                                   [&] { return probes.mcp_tool_executes(cap.entry_point); })) {
                        callback_evidence = Evidence{CapState::Exercised, {}, false};
                    }
                }
                /* Keep the probe's own typed reason; the generic
                 * no-builtin-probe never masks the callback's rejection. */
                if (!outcome.reason.empty() &&
                    outcome.reason != "NODATA:no-builtin-probe") {
                    return {CapState::Declared, {}, false, outcome.reason};
                }
                return callback_evidence;
            }
            if (probes.behaviour_evidence) {
                const std::string receipt =
                    invoke_string([&] { return probes.behaviour_evidence(cap.id); });
                return receipt_evidence(CapState::Exercised, receipt);
            }
            if (probes.behaviour) {
                return invoke_bool([&] { return probes.behaviour(cap.id); })
                           ? Evidence{CapState::Exercised, {}, false}
                           : Evidence{};
            }
            {
                const ProbeOutcome outcome =
                    invoke_outcome([&] { return builtin_behaviour_probe(cap.id); });
                if (!outcome.proved) {
                    /* Keep the probe's own typed reason: collapsing a specific
                     * absence into a generic one hides which call path failed. */
                    if (!outcome.reason.empty()) {
                        return {CapState::Declared, {}, false, outcome.reason};
                    }
                    return {};
                }
                if (!is_receipt(outcome.evidence_sha256)) {
                    /* A probe that proved something but cannot bind it to the
                     * observed post-state is a typed absence, never Exercised. */
                    return {CapState::Declared, "NODATA:no-evidence-receipt", false};
                }
                return {CapState::Exercised, outcome.evidence_sha256, false};
            }
        case ProbeKind::Symbol:
            /* A symbol table is not a call path. It proves nothing. */
            return {};
    }
    return {};
}

bool claims_evidence(CapState state) noexcept {
    return state == CapState::Reachable || state == CapState::Exercised ||
           state == CapState::Observed;
}

bool is_admissible_state(CapState state) noexcept {
    return state == CapState::Exercised || state == CapState::Observed;
}

bool proves_at_least(CapState evidence, CapState claim) noexcept {
    switch (evidence) {
        case CapState::Observed:
            return claim == CapState::Reachable || claim == CapState::Exercised ||
                   claim == CapState::Observed;
        case CapState::Exercised:
            return claim == CapState::Reachable || claim == CapState::Exercised;
        case CapState::Reachable:
            return claim == CapState::Reachable;
        case CapState::Declared:
        case CapState::NoData:
        case CapState::Failed:
            return false;
    }
    return false;
}

size_t probe_kind_index(ProbeKind kind) noexcept {
    switch (kind) {
        case ProbeKind::EntryPoint: return 0;
        case ProbeKind::CallPath:   return 1;
        case ProbeKind::Canary:     return 2;
        case ProbeKind::Behaviour:  return 3;
        case ProbeKind::Symbol:     return 4;
    }
    return 4;
}

} // namespace

/* ------------------------------------------------------ mutation probes --- */

MutationProbeResult run_mutation_probe(const std::function<std::string()>& state_digest,
                                       const std::function<void()>&       mutate) {
    MutationProbeResult result;
    if (!state_digest || !mutate) {
        /* A null callback is typed absence, never a silent pass or fail. */
        result.verdict = "NODATA:no-probe-evidence";
        return result;
    }
    result.pre_digest = invoke_string([&] { return state_digest(); });
    if (!is_receipt(result.pre_digest)) {
        result.verdict = result.pre_digest.empty()
                             ? "NODATA:no-pre-state-digest"
                             : receipt_rejection(result.pre_digest) + ":pre-state";
        return result;
    }
    try {
        mutate();
    } catch (...) {
        result.verdict = "NODATA:mutation-threw";
        return result;
    }
    result.post_digest = invoke_string([&] { return state_digest(); });
    if (!is_receipt(result.post_digest)) {
        result.verdict = result.post_digest.empty()
                             ? "NODATA:no-post-state-digest"
                             : receipt_rejection(result.post_digest) + ":post-state";
        return result;
    }
    if (result.pre_digest == result.post_digest) {
        /* The probe returned a constant: nothing changed, so nothing is proved. */
        result.verdict = "RED:vacuous-probe";
        return result;
    }
    result.proved  = true;
    result.verdict = "OK:mutated";
    result.receipt = receipt_of("mutation", result.pre_digest, result.post_digest);
    return result;
}

/* --------------------------------------------------------- MCP surface --- */

namespace {

/* R34-02: the single canonical MCP tool table. Advertisement (tools/list),
 * classification (mcp_tool_status) and dispatch coverage all derive from this
 * one list, so the name set cannot drift between them. Every entry is exactly
 * one of Implemented, NoData-with-reason or Removed. */
enum class McpToolState { Implemented, NoData, Removed };

struct CanonicalMcpTool {
    const char*  name;
    const char*  description;
    McpToolState state;
    const char*  nodata_reason; /* required iff state == NoData; empty otherwise */
};

constexpr CanonicalMcpTool kCanonicalMcpTools[] = {
    {"harness_status",                   "Live ABI, RSS, live KG epoch, and control status", McpToolState::Implemented, ""},
    {"harness_v3_telemetry",             "Live telemetry snapshot and SPSC ring stats", McpToolState::Implemented, ""},
    {"harness_native_session_telemetry", "Native hns_* session and receipt-chain audit", McpToolState::Implemented, ""},
    {"harness_logs_tail",                "Recent flight recorder and event tail", McpToolState::Implemented, ""},
    {"harness_model_leaderboard",        "Calibrated 2026 local/cloud Wilson-LB leaderboard", McpToolState::NoData, "no-calibrated-leaderboard-data"},
    {"harness_live_monitor",             "Live daemon pulse, quiet hours, and VRAM/thermal state", McpToolState::Implemented, ""},
    {"harness_rd_flow_status",           "7-phase CPN FSM and DualEngineSupervisor status", McpToolState::Implemented, ""},
    {"harness_cognitive_status",         "MetaGNN, MPNNs, and cognitive engine telemetry", McpToolState::Implemented, ""},
    {"harness_set_objective",            "Submit signed mission objective", McpToolState::Implemented, ""},
    {"harness_set_narrative",            "Compile mission clause into content-addressed SSOT", McpToolState::Implemented, ""},
    {"harness_update_reward",            "Update reward weights with operator receipt", McpToolState::Implemented, ""},
    {"harness_enqueue_task",             "Enqueue deduplicated task into SQLite WAL DAG", McpToolState::Implemented, ""},
    {"harness_control",                  "Submit signed control verb (pause/resume/stop)", McpToolState::Implemented, ""},
    {"harness_phase_dag_set",            "Update customizable phase DAG", McpToolState::Implemented, ""},
    {"harness_sync_narratives",          "Re-sync mission narratives and watermark", McpToolState::Implemented, ""},
    {"harness_dispatch_to_local_harness","Dispatch bounded work order to local harness", McpToolState::NoData, "signed-gated:no-local-harness-transport"},
    {"harness_cognitive_evolve",         "Trigger CVT-MAP-Elites / LEVI evolution step", McpToolState::NoData, "signed-gated:no-evolution-engine-bound"},
    {"harness_kg_query",                 "Query live inotify-backed HyperKG and PCSR", McpToolState::Implemented, ""},
    {"harness_kg_unwired",               "List unwired V5 orphan symbols via liveness oracle", McpToolState::Implemented, ""},
    {"harness_kg_gap_plan",              "Compile gap-closing plan from live KG", McpToolState::Implemented, ""},
    {"harness_architecture_blueprint",   "Inspect MIT 8-layer axiomatic blueprint", McpToolState::Implemented, ""},
    {"harness_multihop_query",           "Run 5-hop 6-plane MultiHopCognitiveEngine query", McpToolState::Implemented, ""},
    {"harness_reasoning_query",          "Run 139-relation bitboard non-CoT reasoning", McpToolState::Implemented, ""},
    {"harness_live_inspect",             "Inspect live SemanticLatticeDaemon epoch and watches", McpToolState::Implemented, ""},
    {"harness_sabotage_audit",           "Run 16-engine / 60-vector Fortress audit and honeypots", McpToolState::Implemented, ""},
    {"harness_l1_nodata",                "Inspect open NODATA cells and auto-repair bindings", McpToolState::Implemented, ""},
    {"harness_guard_sandbox",            "Verify Landlock ABI 6 + FICLONE sandbox guard", McpToolState::Implemented, ""},
    {"harness_guard_fleet_bars",         "Verify frontier bars and signed mutation receipts", McpToolState::Implemented, ""},
    {"harness_guard_chaos",              "Verify chaos & failure-mode resilience", McpToolState::Implemented, ""},
    {"harness_guard_wal",                "Verify SQLite WAL durability and busy-error ceiling", McpToolState::Implemented, ""},
    {"harness_guard_rss",                "Verify process VmRSS envelope", McpToolState::Implemented, ""},
    {"harness_guard_regex_kg",           "Verify zero-regex law in KG", McpToolState::Implemented, ""},
    {"harness_guard_gan_72",             "Run executable 72-plane GranularGanSuite", McpToolState::Implemented, ""},
    {"harness_guard_gsn_case",           "Derive 24-node GSN-Lite assurance case", McpToolState::Implemented, ""},
    {"harness_guard_ratchets",           "Evaluate 7 permanent G0 anti-regression ratchets", McpToolState::Implemented, ""},
    {"harness_chat",                     "Run a grounded conversation turn: classify intent, execute read-only control queries, and ground unknown turns into the live KG (typed NODATA when unbound)", McpToolState::Implemented, ""},
    {"harness_phase_dag_get",            "Read active 7-phase DAG configuration", McpToolState::Implemented, ""},
    {"harness_axiomatic_design",         "Run MIT 8-layer lower-triangular V49 check", McpToolState::Implemented, ""},
    {"harness_failure_analytics",        "Inspect failure taxonomy and crash antibodies", McpToolState::Implemented, ""},
    {"harness_gnn_salience",             "Query live MetaGNN 3-hop salience scores", McpToolState::Implemented, ""},
    {"harness_mcts_plan",                "Run GNNPUCTMCTS / QHD / ArgonPlus planning", McpToolState::Implemented, ""},
    {"harness_tesseract_status",         "Live Tesseract generation, Merkle root, symbol counts, ProjectionLossReceipt, F1-F12 falsifiers, and C0-C5 maturity", McpToolState::Implemented, ""},
    {"harness_hpc_audit",                "Deep symbol/header/class/field/function HPC/memory/IO findings, 66-plane bivector/Ricci bottlenecks, and /proc/self telemetry", McpToolState::Implemented, ""},
    {"harness_minimax_gan",              "True minimax co-evolutionary Graph GAN metrics, held-out AUROC, evasions, antibodies, and live KG audit findings", McpToolState::Implemented, ""},
    {"harness_memory_ingest",            "Ingest agent-session databases into the project-scoped memory ledger", McpToolState::Implemented, ""},
    {"harness_memory_stats",             "Aggregate counters for the project-scoped memory ledger", McpToolState::Implemented, ""},
    {"harness_memory_query",             "Query chronological records from the project-scoped memory ledger", McpToolState::Implemented, ""},
    {"harness_research_phase",           "Run the research/planning phase: ingest agent sessions, fold project memory, build the MAG, and write the architecture ledger", McpToolState::Implemented, ""},
    {"harness_rdf_query",                "Run a SPARQL query over the live HyperKG RDF projection", McpToolState::Implemented, ""},
    {"harness_inbox_ask",                "Ask the operator inbox a question (deduplicated by normalized text)", McpToolState::Implemented, ""},
    {"harness_inbox_pending",            "List open operator-inbox questions by priority then age", McpToolState::Implemented, ""},
    {"harness_inbox_poll",               "Poll the operator inbox for the next open question (per-client cursor)", McpToolState::Implemented, ""},
    {"harness_inbox_answer",             "Answer an open operator-inbox question, optionally decomposing it into child questions", McpToolState::Implemented, ""},
    {"harness_inbox_get",                "Fetch one operator-inbox question by id", McpToolState::Implemented, ""},
    {"harness_inbox_expire",             "Expire an open operator-inbox question (superseded|stale|cancelled)", McpToolState::Implemented, ""},
    {"harness_inbox_receipt",            "Canonical SHA-256 receipt over the operator-inbox state", McpToolState::Implemented, ""},
    {"harness_upgrade_status",           "Read staged self-upgrade state (read-only)", McpToolState::Implemented, ""},
    {"harness_project_list",             "List portfolio projects and the in-memory project registry (read-only)", McpToolState::Implemented, ""},
    /* Federation isolation introspection (TOL-08). Dispatched in
     * src/surfaces/cyber_mcp.cpp as a read-only per-client record: client and
     * session ids, state root, per-client DB paths, the negotiated protocol
     * record and exchange counters. Naming another client is what makes
     * cross-client isolation observable; the snapshot itself cannot mutate. */
    {"harness_client_state",             "Read-only per-client federation state: ids, state root, DB paths, protocol record and counters", McpToolState::Implemented, ""},
    {"harness_workspace_secret_report",  "Read-only workspace secret-scan report: persisted span-only findings for a ledger DB, or a real temp-ledger scan probe receipt", McpToolState::Implemented, ""},
};

/* ------------------------------------------------- canonical arg schemas ---
 *
 * Every canonical tool declares its accepted argument keys here, and the
 * dispatch boundary in src/surfaces/cyber_mcp.cpp enforces exactly this schema
 * (one validator, not one bespoke check per handler). A handler-level check is
 * defence in depth; the boundary is authoritative.
 *
 * The reserved envelope argument `client_id` is added to every generated
 * schema: it selects the federation client scope and is consumed before a
 * handler runs. Types are JSON types; `enum_csv` is a closed string set and
 * `items_type` the element type of an array. */
constexpr McpArgSpec string_arg(std::string_view name) {
    return {name.data(), McpArgType::String, false, nullptr, nullptr};
}
constexpr McpArgSpec integer_arg(std::string_view name) {
    return {name.data(), McpArgType::Integer, false, nullptr, nullptr};
}
constexpr McpArgSpec number_arg(std::string_view name) {
    return {name.data(), McpArgType::Number, false, nullptr, nullptr};
}
constexpr McpArgSpec boolean_arg(std::string_view name) {
    return {name.data(), McpArgType::Boolean, false, nullptr, nullptr};
}
constexpr McpArgSpec enum_arg(std::string_view name, const char* values) {
    return {name.data(), McpArgType::String, false, values, nullptr};
}
constexpr McpArgSpec array_arg(std::string_view name, const char* items) {
    return {name.data(), McpArgType::Array, false, nullptr, items};
}
constexpr McpArgSpec kSignedArgs[] = {
    string_arg("signer"), string_arg("signature"),
};
constexpr McpArgSpec kSetObjectiveArgs[] = {
    string_arg("signer"),    string_arg("signature"),   string_arg("objective_id"),
    string_arg("text"),      string_arg("narrative"),   string_arg("title"),
    string_arg("clause_sha256"), string_arg("target_metric"), number_arg("reward_weight"),
};
constexpr McpArgSpec kSetNarrativeArgs[] = {
    string_arg("signer"), string_arg("signature"), string_arg("text"), string_arg("narrative"),
};
constexpr McpArgSpec kUpdateRewardArgs[] = {
    string_arg("signer"), string_arg("signature"), string_arg("objective_id"),
    number_arg("reward_weight"), array_arg("weights", "number"),
};
constexpr McpArgSpec kEnqueueTaskArgs[] = {
    string_arg("signer"),      string_arg("signature"), string_arg("phase"),
    string_arg("granularity"), string_arg("file"),      string_arg("target_path"),
    string_arg("symbol"),      string_arg("status"),    string_arg("failure_reason"),
    string_arg("pillar"),
};
constexpr McpArgSpec kControlArgs[] = {
    string_arg("signer"), string_arg("signature"), string_arg("verb"),
    string_arg("command"), string_arg("action"), string_arg("op"),
};
constexpr McpArgSpec kPhaseDagSetArgs[] = {
    string_arg("signer"), string_arg("signature"), string_arg("dag_id"),
    string_arg("name"),   string_arg("spec"),      string_arg("dag"),
};
constexpr McpArgSpec kKgQueryArgs[] = {
    string_arg("qname"), string_arg("target"), string_arg("symbol"), string_arg("cid"),
};
constexpr McpArgSpec kKgUnwiredArgs[] = {string_arg("repo")};
constexpr McpArgSpec kMultihopArgs[] = {
    string_arg("target"), string_arg("cid"), string_arg("qname"),
    integer_arg("token_budget"), integer_arg("max_hops"),
};
constexpr McpArgSpec kReasoningArgs[] = {
    string_arg("relation_a"), string_arg("a"), string_arg("relation_b"), string_arg("b"),
};
constexpr McpArgSpec kPhaseDagGetArgs[] = {string_arg("phase")};
constexpr McpArgSpec kHpcAuditArgs[] = {string_arg("binary")};
constexpr McpArgSpec kChatArgs[] = {
    string_arg("message"), string_arg("input"), string_arg("prompt"), string_arg("text"),
    string_arg("conversation_id"), string_arg("conversation"),
    string_arg("session_id"), string_arg("session_key"),
};
constexpr McpArgSpec kMemoryIngestArgs[] = {
    string_arg("out"), string_arg("store"), string_arg("fold"),
    string_arg("include_tool"), string_arg("include_reasoning"),
};
constexpr McpArgSpec kMemoryStatsArgs[] = {string_arg("store")};
constexpr McpArgSpec kMemoryQueryArgs[] = {
    string_arg("store"), string_arg("project"), string_arg("kind"), string_arg("role"),
    integer_arg("limit"),
};
constexpr McpArgSpec kResearchPhaseArgs[] = {
    string_arg("harness_root"), string_arg("workspace_db"),
    enum_arg("proposer", "subq,off"), integer_arg("max_sources"), boolean_arg("json"),
};
constexpr McpArgSpec kRdfQueryArgs[] = {
    string_arg("sparql"), string_arg("query"), enum_arg("format", "json,turtle"),
    integer_arg("limit"),
};
constexpr McpArgSpec kInboxAskArgs[] = {
    string_arg("db"), string_arg("text"), string_arg("question"), string_arg("project"),
    string_arg("context"), number_arg("priority"),
};
constexpr McpArgSpec kInboxPendingArgs[] = {string_arg("db"), integer_arg("limit")};
constexpr McpArgSpec kInboxPollArgs[] = {string_arg("db")};
constexpr McpArgSpec kInboxAnswerArgs[] = {
    string_arg("db"), string_arg("id"), string_arg("question_id"),
    string_arg("answer"), string_arg("text"), boolean_arg("decompose"),
};
constexpr McpArgSpec kInboxGetArgs[] = {
    string_arg("db"), string_arg("id"), string_arg("question_id"),
};
constexpr McpArgSpec kInboxExpireArgs[] = {
    string_arg("db"), string_arg("id"), string_arg("question_id"),
    enum_arg("reason", "superseded,stale,cancelled"), string_arg("detail"),
};
constexpr McpArgSpec kInboxReceiptArgs[] = {string_arg("db")};
constexpr McpArgSpec kUpgradeStatusArgs[] = {string_arg("dir")};
constexpr McpArgSpec kProjectListArgs[] = {string_arg("portfolio"), string_arg("db")};
constexpr McpArgSpec kWorkspaceSecretReportArgs[] = {string_arg("db")};
constexpr McpArgSpec kMctsPlanArgs[] = {
    integer_arg("simulations"), integer_arg("max_depth"), string_arg("root"), string_arg("target"),
};

#define CYBER_MCP_ARGS(a) a, (sizeof(a) / sizeof((a)[0]))
struct McpToolSpecEntry {
    const char*        name;
    const McpArgSpec*  args;
    std::size_t        count;
};
constexpr McpToolSpecEntry tool_spec(const char* name, const McpArgSpec* args,
                                     std::size_t count) {
    return {name, args, count};
}
constexpr McpToolSpecEntry kMcpToolSpecs[] = {
    tool_spec("harness_status", nullptr, 0),
    tool_spec("harness_v3_telemetry", nullptr, 0),
    tool_spec("harness_native_session_telemetry", nullptr, 0),
    tool_spec("harness_logs_tail", nullptr, 0),
    tool_spec("harness_model_leaderboard", nullptr, 0),
    tool_spec("harness_live_monitor", nullptr, 0),
    tool_spec("harness_rd_flow_status", nullptr, 0),
    tool_spec("harness_cognitive_status", nullptr, 0),
    tool_spec("harness_set_objective", CYBER_MCP_ARGS(kSetObjectiveArgs)),
    tool_spec("harness_set_narrative", CYBER_MCP_ARGS(kSetNarrativeArgs)),
    tool_spec("harness_update_reward", CYBER_MCP_ARGS(kUpdateRewardArgs)),
    tool_spec("harness_enqueue_task", CYBER_MCP_ARGS(kEnqueueTaskArgs)),
    tool_spec("harness_control", CYBER_MCP_ARGS(kControlArgs)),
    tool_spec("harness_phase_dag_set", CYBER_MCP_ARGS(kPhaseDagSetArgs)),
    tool_spec("harness_sync_narratives", CYBER_MCP_ARGS(kSignedArgs)),
    tool_spec("harness_dispatch_to_local_harness", CYBER_MCP_ARGS(kSignedArgs)),
    tool_spec("harness_cognitive_evolve", CYBER_MCP_ARGS(kSignedArgs)),
    tool_spec("harness_kg_query", CYBER_MCP_ARGS(kKgQueryArgs)),
    tool_spec("harness_kg_unwired", CYBER_MCP_ARGS(kKgUnwiredArgs)),
    tool_spec("harness_kg_gap_plan", nullptr, 0),
    tool_spec("harness_architecture_blueprint", nullptr, 0),
    tool_spec("harness_multihop_query", CYBER_MCP_ARGS(kMultihopArgs)),
    tool_spec("harness_reasoning_query", CYBER_MCP_ARGS(kReasoningArgs)),
    tool_spec("harness_live_inspect", nullptr, 0),
    tool_spec("harness_sabotage_audit", nullptr, 0),
    tool_spec("harness_l1_nodata", nullptr, 0),
    tool_spec("harness_guard_sandbox", nullptr, 0),
    tool_spec("harness_guard_fleet_bars", nullptr, 0),
    tool_spec("harness_guard_chaos", nullptr, 0),
    tool_spec("harness_guard_wal", nullptr, 0),
    tool_spec("harness_guard_rss", nullptr, 0),
    tool_spec("harness_guard_regex_kg", nullptr, 0),
    tool_spec("harness_guard_gan_72", nullptr, 0),
    tool_spec("harness_guard_gsn_case", nullptr, 0),
    tool_spec("harness_guard_ratchets", nullptr, 0),
    tool_spec("harness_chat", CYBER_MCP_ARGS(kChatArgs)),
    tool_spec("harness_phase_dag_get", CYBER_MCP_ARGS(kPhaseDagGetArgs)),
    tool_spec("harness_axiomatic_design", nullptr, 0),
    tool_spec("harness_failure_analytics", nullptr, 0),
    tool_spec("harness_gnn_salience", nullptr, 0),
    tool_spec("harness_mcts_plan", CYBER_MCP_ARGS(kMctsPlanArgs)),
    tool_spec("harness_tesseract_status", nullptr, 0),
    tool_spec("harness_hpc_audit", CYBER_MCP_ARGS(kHpcAuditArgs)),
    tool_spec("harness_minimax_gan", nullptr, 0),
    tool_spec("harness_memory_ingest", CYBER_MCP_ARGS(kMemoryIngestArgs)),
    tool_spec("harness_memory_stats", CYBER_MCP_ARGS(kMemoryStatsArgs)),
    tool_spec("harness_memory_query", CYBER_MCP_ARGS(kMemoryQueryArgs)),
    tool_spec("harness_research_phase", CYBER_MCP_ARGS(kResearchPhaseArgs)),
    tool_spec("harness_rdf_query", CYBER_MCP_ARGS(kRdfQueryArgs)),
    tool_spec("harness_inbox_ask", CYBER_MCP_ARGS(kInboxAskArgs)),
    tool_spec("harness_inbox_pending", CYBER_MCP_ARGS(kInboxPendingArgs)),
    tool_spec("harness_inbox_poll", CYBER_MCP_ARGS(kInboxPollArgs)),
    tool_spec("harness_inbox_answer", CYBER_MCP_ARGS(kInboxAnswerArgs)),
    tool_spec("harness_inbox_get", CYBER_MCP_ARGS(kInboxGetArgs)),
    tool_spec("harness_inbox_expire", CYBER_MCP_ARGS(kInboxExpireArgs)),
    tool_spec("harness_inbox_receipt", CYBER_MCP_ARGS(kInboxReceiptArgs)),
    tool_spec("harness_upgrade_status", CYBER_MCP_ARGS(kUpgradeStatusArgs)),
    tool_spec("harness_project_list", CYBER_MCP_ARGS(kProjectListArgs)),
    tool_spec("harness_client_state", nullptr, 0),
    tool_spec("harness_workspace_secret_report", CYBER_MCP_ARGS(kWorkspaceSecretReportArgs)),
};
#undef CYBER_MCP_ARGS

constexpr std::string_view sv(const char* s) { return s == nullptr ? std::string_view{} : std::string_view{s}; }

/* No canonical tool may exist without a declared schema, and no schema may
 * name a tool the canonical table does not advertise. Adding a tool without a
 * schema is a compile error, not a silently permissive default. */
constexpr bool canonical_tools_have_schemas() {
    for (const auto& tool : kCanonicalMcpTools) {
        if (tool.state == McpToolState::Removed) continue;
        bool found = false;
        for (const auto& spec : kMcpToolSpecs) {
            if (sv(spec.name) == sv(tool.name)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    for (const auto& spec : kMcpToolSpecs) {
        bool found = false;
        for (const auto& tool : kCanonicalMcpTools) {
            if (tool.state != McpToolState::Removed && sv(spec.name) == sv(tool.name)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}
static_assert(canonical_tools_have_schemas(),
              "every canonical MCP tool needs exactly one declared argument schema");

constexpr bool canonical_table_is_well_formed() {
    size_t advertised = 0;
    constexpr size_t n = sizeof(kCanonicalMcpTools) / sizeof(kCanonicalMcpTools[0]);
    for (size_t i = 0; i < n; ++i) {
        const CanonicalMcpTool& t = kCanonicalMcpTools[i];
        if (t.state == McpToolState::Removed) {
            if (!sv(t.nodata_reason).empty()) return false;
            continue;
        }
        ++advertised;
        if (sv(t.name).empty() || sv(t.description).empty()) return false;
        if (t.state == McpToolState::Implemented) {
            if (!sv(t.nodata_reason).empty()) return false;
        } else if (sv(t.nodata_reason).empty()) {
            return false;
        }
        for (size_t j = i + 1; j < n; ++j) {
            if (sv(t.name) == sv(kCanonicalMcpTools[j].name)) return false;
        }
    }
    return advertised == 60;
}
static_assert(canonical_table_is_well_formed(),
              "canonical MCP tool table must advertise exactly 60 unique, well-formed tools");

const McpToolSpecEntry* spec_for(std::string_view name) {
    for (const auto& spec : kMcpToolSpecs) {
        if (sv(spec.name) == name) return &spec;
    }
    return nullptr;
}

const char* mcp_arg_type_name(McpArgType type) {
    switch (type) {
        case McpArgType::String:  return "string";
        case McpArgType::Integer: return "integer";
        case McpArgType::Number:  return "number";
        case McpArgType::Boolean: return "boolean";
        case McpArgType::Array:   return "array";
    }
    return "string";
}

/* {"type":"object","properties":{...},"required":[...],
 *  "additionalProperties":false}. `client_id` is the reserved envelope
 * argument every tool accepts (it is consumed at the dispatch boundary). */
std::string schema_json(const McpArgSpec* args, std::size_t count) {
    std::string out = "{\"type\":\"object\",\"properties\":{";
    bool first = true;
    auto add = [&](std::string_view name, McpArgType type, const char* enum_csv,
                   const char* items_type) {
        if (!first) out.push_back(',');
        first = false;
        out += "\"";
        out += name;
        out += "\":{\"type\":\"";
        out += mcp_arg_type_name(type);
        out += "\"";
        if (enum_csv != nullptr) {
            out += ",\"enum\":[";
            std::string_view rest(enum_csv);
            bool first_value = true;
            while (!rest.empty()) {
                const std::size_t comma = rest.find(',');
                const std::string_view token = rest.substr(0, comma);
                if (!first_value) out.push_back(',');
                first_value = false;
                out += "\"";
                out += token;
                out += "\"";
                if (comma == std::string_view::npos) break;
                rest.remove_prefix(comma + 1);
            }
            out += "]";
        }
        if (items_type != nullptr) {
            out += ",\"items\":{\"type\":\"";
            out += items_type;
            out += "\"}";
        }
        out += "}";
    };
    for (std::size_t i = 0; i < count; ++i) {
        const McpArgSpec& arg = args[i];
        add(sv(arg.name), arg.type, arg.enum_csv, arg.items_type);
    }
    add("client_id", McpArgType::String, nullptr, nullptr);
    out += "},\"required\":[";
    bool first_required = true;
    for (std::size_t i = 0; i < count; ++i) {
        if (!args[i].required) continue;
        if (!first_required) out.push_back(',');
        first_required = false;
        out += "\"";
        out += args[i].name;
        out += "\"";
    }
    out += "],\"additionalProperties\":false}";
    return out;
}

/* The advertised tool registry: the canonical table at process start plus any
 * tool the v3 catalog registered at runtime. Descriptions and schemas are kept
 * alongside so advertisement, dispatch classification and argument validation
 * all read the same records. */
struct McpRegistry {
    std::vector<McpToolStatus>         statuses;
    std::map<std::string, std::string>  descriptions;
    std::map<std::string, std::string>  schemas;
};

McpRegistry& mcp_registry() {
    static McpRegistry registry = [] {
        McpRegistry out;
        for (const auto& tool : kCanonicalMcpTools) {
            if (tool.state == McpToolState::Removed) continue;
            out.statuses.push_back({tool.name, tool.state == McpToolState::Implemented,
                                    tool.nodata_reason});
            out.descriptions.emplace(tool.name, tool.description);
            const McpToolSpecEntry* spec = spec_for(tool.name);
            out.schemas.emplace(tool.name,
                                spec == nullptr ? std::string{}
                                                : schema_json(spec->args, spec->count));
        }
        return out;
    }();
    return registry;
}

} // namespace

const std::vector<McpToolStatus>& mcp_tool_status() {
    return mcp_registry().statuses;
}

const char* mcp_tool_description(std::string_view name) {
    const auto& descriptions = mcp_registry().descriptions;
    const auto it = descriptions.find(std::string(name));
    return it == descriptions.end() ? nullptr : it->second.c_str();
}

std::string mcp_tool_input_schema(std::string_view name) {
    const auto& schemas = mcp_registry().schemas;
    const auto it = schemas.find(std::string(name));
    return it == schemas.end() ? std::string{} : it->second;
}

bool register_mcp_tool(std::string name, std::string description, bool implemented,
                       std::string nodata_reason, std::string input_schema_json) {
    if (name.empty() || input_schema_json.empty()) return false;
    McpRegistry& registry = mcp_registry();
    for (const auto& status : registry.statuses) {
        if (status.name == name) return false;
    }
    cyber::json::ParseResult parsed = cyber::json::parse(input_schema_json);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) return false;

    /* Publish the reserved envelope argument the boundary always accepts. */
    cyber::json::Value* properties = nullptr;
    for (auto& field : parsed.value.fields) {
        if (field.first == "properties" &&
            field.second.kind == cyber::json::Value::Kind::Object) {
            properties = &field.second;
            break;
        }
    }
    cyber::json::Value client_schema;
    client_schema.kind = cyber::json::Value::Kind::Object;
    cyber::json::Value client_type;
    client_type.kind = cyber::json::Value::Kind::String;
    client_type.text = "string";
    client_schema.fields.push_back({"type", client_type});
    if (properties == nullptr) {
        cyber::json::Value props;
        props.kind = cyber::json::Value::Kind::Object;
        props.fields.push_back({"client_id", client_schema});
        parsed.value.fields.push_back({"properties", props});
    } else if (properties->find("client_id") == nullptr) {
        properties->fields.push_back({"client_id", client_schema});
    }

    /* Strict by default: an MCP tool argument object is closed unless the
     * catalog explicitly declares it open, so published and enforced policy
     * agree and an unknown key is never silently accepted. */
    if (parsed.value.find("additionalProperties") == nullptr) {
        cyber::json::Value closed;
        closed.kind = cyber::json::Value::Kind::Bool;
        closed.boolean = false;
        parsed.value.fields.push_back({"additionalProperties", closed});
    }

    std::string canonical_schema;
    if (!cyber::json::serialize(parsed.value, &canonical_schema)) return false;

    registry.statuses.push_back({std::move(name), implemented, std::move(nodata_reason)});
    registry.descriptions[registry.statuses.back().name] = std::move(description);
    registry.schemas[registry.statuses.back().name] = std::move(canonical_schema);
    return true;
}

/* ------------------------------------------------------------ registry --- */

void CapabilityRegistry::add(Capability capability) {
    capabilities_.push_back(std::move(capability));
}

std::string CapabilityRegistry::to_canonical_json() const {
    std::vector<const Capability*> ordered;
    ordered.reserve(capabilities_.size());
    for (const auto& cap : capabilities_) ordered.push_back(&cap);
    std::sort(ordered.begin(), ordered.end(),
              [](const Capability* a, const Capability* b) { return a->id < b->id; });

    std::string out;
    out += "{\"capabilities\":[";
    for (size_t i = 0; i < ordered.size(); ++i) {
        const Capability& cap = *ordered[i];
        if (i > 0) out.push_back(',');
        out += "{\"entry_point\":";
        append_json_string(out, cap.entry_point);
        out += ",\"id\":";
        append_json_string(out, cap.id);
        out += ",\"nodata_reason\":";
        append_json_string(out, cap.nodata_reason);
        out += ",\"probe_kind\":";
        append_json_string(out, probe_kind_name(cap.probe));
        out += ",\"production_binary\":";
        append_json_string(out, cap.production_binary);
        out += ",\"state\":";
        append_json_string(out, cap_state_name(cap.state));
        out += ",\"telemetry\":";
        append_json_string(out, cap.telemetry);
        out += ",\"test_ids\":[";
        const auto test_ids = sorted_copy(cap.test_ids);
        for (size_t j = 0; j < test_ids.size(); ++j) {
            if (j > 0) out.push_back(',');
            append_json_string(out, test_ids[j]);
        }
        out += "]}";
    }
    out += "],\"schema\":\"cyber.capability_registry.v1\"}";
    return out;
}

std::string CapabilityRegistry::sha256_hex() const {
    return cyber::core::sha256_hex(to_canonical_json());
}

/* ----------------------------------------------------------- self-check --- */

SelfCheckReport run_self_check(const CapabilityRegistry& registry,
                               const SelfCheckProbes&     probes) {
    /* This function executing is itself the CallPath evidence for
     * surface.self_check. It is a runtime flag, not a symbol lookup. The
     * receipt bound to it is the SHA-256 of the exact manifest executed over,
     * so the call-path claim names the artifact it observed instead of a bare
     * bool. */
    g_self_check_ran.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(g_self_check_receipt_mu);
        g_self_check_receipt = registry.sha256_hex();
    }

    SelfCheckReport report;
    report.total = registry.all().size();
    report.rule =
        "failure = claim exceeds probe evidence; NoData is never a failure; "
        "Symbol proves nothing";

    constexpr ProbeKind kProbeKinds[] = {ProbeKind::EntryPoint, ProbeKind::CallPath,
                                         ProbeKind::Canary, ProbeKind::Behaviour,
                                         ProbeKind::Symbol};
    std::vector<ProbeKindSummary> summary;
    summary.reserve(5);
    for (const ProbeKind kind : kProbeKinds) summary.push_back(ProbeKindSummary{kind, 0, 0, 0, 0});

    std::string caps_json;
    for (const auto& cap : registry.all()) {
        Evidence evidence = probe_evidence(cap, probes);
        /* Admission rule: Exercised/Observed evidence must be bound to a
         * receipt (or be receipt-backed process-local runtime evidence). A
         * probe that returns pass without one is a typed absence, never a
         * silent promotion. */
        bool downgraded = false;
        if ((evidence.state == CapState::Exercised ||
             evidence.state == CapState::Observed) &&
            !has_admissible_receipt(evidence)) {
            evidence.state = CapState::Declared;
            downgraded = true;
        }
        CapState effective = cap.state;
        bool untyped_nodata = false;

        if (cap.state == CapState::Failed) {
            /* Failed is terminal and distinct from NoData. It is a failure,
             * never counted as nodata, and never admissible even if a probe
             * happens to run: a disproof is not undone by liveness. */
            report.failures.push_back(cap.id + ": declared Failed");
        } else if (cap.state == CapState::NoData) {
            /* NoData requires a typed reason. An untyped absence is a
             * malformed entry, not an honest one. */
            if (cap.nodata_reason.empty()) {
                untyped_nodata = true;
                report.failures.push_back(cap.id + ": NoData without a typed reason");
                ++report.nodata;
            } else if (evidence.state == CapState::Exercised ||
                       evidence.state == CapState::Observed) {
                /* NoData is never a pass by itself: only a real (non-Symbol)
                 * probe that proves at least Exercised can promote it. */
                effective = evidence.state;
            } else {
                ++report.nodata;
            }
        } else if (claims_evidence(cap.state) &&
                   !proves_at_least(evidence.state, cap.state)) {
            report.failures.push_back(
                cap.id + ": claims " + cap_state_name(cap.state) + " but " +
                probe_kind_name(cap.probe) + " probe proves " +
                cap_state_name(evidence.state) +
                (evidence.rejection.empty() ? std::string{}
                                            : " (" + evidence.rejection + ")"));
        }

        const bool admissible =
            is_admissible_state(effective) && proves_at_least(evidence.state, effective);
        if (admissible) ++report.admissible;

        ProbeKindSummary& tally = summary[probe_kind_index(cap.probe)];
        ++tally.total;
        if (evidence.state == CapState::Reachable ||
            evidence.state == CapState::Exercised ||
            evidence.state == CapState::Observed) {
            ++tally.proved;
        }
        if (effective == CapState::NoData) ++tally.nodata;
        if (admissible) ++tally.admissible;

        if (!caps_json.empty()) caps_json.push_back(',');
        caps_json += "{\"evidence\":";
        append_json_string(caps_json, cap_state_name(evidence.state));
        caps_json += ",\"id\":";
        append_json_string(caps_json, cap.id);
        /* Legacy field kept for existing consumers: "pass" iff the probe proved
         * at least Reachable. The authoritative detail is probe_kind/evidence. */
        caps_json += ",\"probe\":";
        append_json_string(caps_json,
                           evidence.state == CapState::Declared ? "fail" : "pass");
        caps_json += ",\"probe_kind\":";
        append_json_string(caps_json, probe_kind_name(cap.probe));
        caps_json += ",\"receipt\":";
        if (effective == CapState::Failed) {
            append_json_string(caps_json, "RED:failed");
        } else if (untyped_nodata) {
            append_json_string(caps_json, "NODATA:untyped-absence");
        } else if (!evidence.receipt.empty()) {
            /* Either a 64-hex receipt or a typed NODATA:<reason> marker. */
            append_json_string(caps_json, evidence.receipt);
        } else if (!evidence.rejection.empty()) {
            /* A receipt was produced but refused: say exactly why. */
            append_json_string(caps_json, evidence.rejection);
        } else if (downgraded && evidence.runtime) {
            /* The shipped path ran but persisted no receivable artifact. */
            append_json_string(caps_json, "NODATA:runtime-evidence");
        } else if (downgraded) {
            append_json_string(caps_json, "NODATA:no-evidence-receipt");
        } else if (evidence.runtime) {
            append_json_string(caps_json, "NODATA:runtime-evidence");
        } else {
            append_json_string(caps_json, "NODATA:no-probe-evidence");
        }
        caps_json += ",\"state\":";
        append_json_string(caps_json, cap_state_name(effective));
        caps_json.push_back('}');
    }

    report.by_probe_kind = summary;
    report.ok = report.failures.empty();
    report.exit_code = report.ok ? 0 : 2;

    std::string json = "{\"admissible\":";
    json += std::to_string(report.admissible);
    json += ",\"capabilities\":[";
    json += caps_json;
    json += "],\"exit_code\":";
    json += std::to_string(report.exit_code);
    json += ",\"failures\":[";
    for (size_t i = 0; i < report.failures.size(); ++i) {
        if (i > 0) json.push_back(',');
        append_json_string(json, report.failures[i]);
    }
    json += "],\"nodata\":";
    json += std::to_string(report.nodata);
    json += ",\"ok\":";
    json += report.ok ? "true" : "false";
    json += ",\"probe_summary\":[";
    for (size_t i = 0; i < summary.size(); ++i) {
        if (i > 0) json.push_back(',');
        json += "{\"admissible\":";
        json += std::to_string(summary[i].admissible);
        json += ",\"kind\":";
        append_json_string(json, probe_kind_name(summary[i].kind));
        json += ",\"nodata\":";
        json += std::to_string(summary[i].nodata);
        json += ",\"proved\":";
        json += std::to_string(summary[i].proved);
        json += ",\"total\":";
        json += std::to_string(summary[i].total);
        json.push_back('}');
    }
    json += "],\"rule\":";
    append_json_string(json, report.rule);
    json += ",\"total\":";
    json += std::to_string(report.total);
    json.push_back('}');
    report.json = std::move(json);
    return report;
}

/* --------------------------------------------------- frontier canaries --- */

namespace {

std::string canary_belief_state() {
    cyber::control::belief::BeliefState bs;
    cyber::control::belief::BeliefProposal open;
    open.clause_id     = "c1";
    open.text          = "canary claim";
    open.target        = cyber::control::belief::ClauseState::Open;
    open.evidence_kind = cyber::control::belief::EvidenceKind::ClauseIssued;
    open.evidence_ref  = "src:canary";
    if (!bs.apply(open).admitted) return {};

    /* No-surprise repeat must be rejected. */
    const auto dup = bs.apply(open);
    if (dup.admitted || dup.decision != cyber::control::belief::GateDecision::RejectedNoSurprise) return {};

    /* Unjustified flip to Verified must be rejected. */
    cyber::control::belief::BeliefProposal bad;
    bad.clause_id     = "c1";
    bad.text          = "unverified";
    bad.target        = cyber::control::belief::ClauseState::Verified;
    bad.evidence_kind = cyber::control::belief::EvidenceKind::None;
    const auto rej = bs.apply(bad);
    if (rej.admitted || rej.decision != cyber::control::belief::GateDecision::RejectedUnjustifiedFlip) return {};

    /* Receipt-backed flip must succeed and verify; tampering must fail closed. */
    cyber::control::belief::BeliefProposal ok = bad;
    ok.evidence_kind = cyber::control::belief::EvidenceKind::VerifierReceipt;
    ok.evidence_ref  = "sha256:canary";
    if (!bs.apply(ok).admitted) return {};
    if (!bs.verify_chain().ok) return {};

    auto tampered = bs.entries();
    tampered[0].text += "!";
    if (cyber::control::belief::BeliefState::verify_entries(tampered).ok) return {};
    return receipt_of("canary:belief.state", bs.head_hash(),
                      std::to_string(bs.clause_count()));
}

std::string canary_repair_clause_mask() {
    const std::string draft = "line1\nline2\nBAD\nline4\nline5\nline6\n";
    auto verifier = [](std::string_view text) {
        cyber::clause_repair::VerifierReport rep;
        if (text.find("BAD") != std::string_view::npos) {
            cyber::clause_repair::VerifierFailure f;
            f.clause_id  = "CLAUSE:bad";
            f.reason     = "contains BAD";
            f.start_line = 3;
            f.end_line   = 3;
            rep.failures.push_back(std::move(f));
        }
        return rep;
    };
    auto infill = [](const cyber::clause_repair::InfillRequest&) { return std::string("GOOD\n"); };

    cyber::clause_repair::ClauseRepairConfig cfg;
    cfg.enabled = true;
    const auto res = cyber::clause_repair::run_clause_repair(draft, verifier, infill, cfg);
    if (!res.accepted || res.outcome != cyber::clause_repair::ClauseRepairOutcome::AcceptedClean ||
        res.receipts.empty()) {
        return {};
    }

    cyber::clause_repair::ClauseRepairConfig off_cfg;
    off_cfg.enabled = false;
    const auto off = cyber::clause_repair::run_clause_repair(draft, verifier, infill, off_cfg);
    if (off.accepted || off.outcome != cyber::clause_repair::ClauseRepairOutcome::DisabledRejected) {
        return {};
    }
    return receipt_of("canary:repair.clause_mask", res.receipts.front().draft_before_sha,
                      res.receipts.front().draft_after_sha);
}

std::string canary_verify_energy_vector() {
    cyber::energy::TextVerifierSpec spec;
    spec.required_tokens  = {"RECEIPT"};
    spec.forbidden_tokens = {"FAKE"};
    const auto checker = cyber::energy::make_text_checker(spec);
    auto proposer = [](std::size_t attempt, std::uint64_t,
                       const std::vector<cyber::energy::EnergyTerm>&, int) {
        cyber::energy::Candidate c;
        c.id   = "c" + std::to_string(attempt);
        c.text = (attempt == 0) ? "bad FAKE" : "good RECEIPT";
        return c;
    };

    cyber::energy::EnergyVerifierConfig cfg;
    cfg.k_candidates     = 2;
    cfg.verifier_enabled = true;
    const auto rec = cyber::energy::run_energy_verifier(cfg, proposer, checker);
    if (!rec.accepted_ok() || !rec.accepted.has_value() ||
        rec.accepted->text != "good RECEIPT" || !is_receipt(rec.sha256)) {
        return {};
    }

    /* MODEL-provenance term must be demoted from hard. */
    auto model_checker = [](const cyber::energy::Candidate&) {
        cyber::energy::EnergyTerm t;
        t.id         = "model.score";
        t.kind       = cyber::energy::EnergyKind::ModelScore;
        t.value      = 1.0;
        t.hard       = true;
        t.provenance = cyber::energy::TermProvenance::Model;
        return std::vector<cyber::energy::EnergyTerm>{t};
    };
    const auto ev = cyber::energy::evaluate_candidate({"m", "x"}, model_checker, cyber::energy::EnergyWeights{});
    if (ev.terms.empty() || !ev.terms[0].demoted_from_hard || ev.terms[0].effective_hard()) {
        return {};
    }
    return receipt_of("canary:verify.energy_vector", rec.sha256,
                      std::to_string(rec.model_calls));
}

std::string canary_bridge_elicitation() {
    struct CanaryKg final : public cyber::control::BridgeKg {
        bool has_node(std::string_view n) const override {
            return n == "Alpha" || n == "BridgeX" || n == "Beta";
        }
        std::vector<cyber::control::KgNeighbor> neighbors(std::string_view n) const override {
            if (n == "Alpha") return {{"BridgeX", "rel", "ev1"}};
            if (n == "BridgeX") return {{"Alpha", "rel", "ev1"}, {"Beta", "rel", "ev2"}};
            if (n == "Beta") return {{"BridgeX", "rel", "ev2"}};
            return {};
        }
        std::uint32_t degree(std::string_view n) const override {
            return n == "BridgeX" ? 2u : 1u;
        }
        std::vector<std::string> node_names() const override {
            return {"Alpha", "BridgeX", "Beta"};
        }
    };
    CanaryKg kg;
    cyber::control::EntitySource src;
    src.kg_nodes = kg.node_names();
    cyber::control::BridgeElicitationOptions opts;
    opts.enabled = true;
    const std::string orig = "Link Alpha to Beta.";
    const auto ok = cyber::control::elicit_bridge(
        kg, src, orig, orig,
        [](std::string_view) { return std::string("BridgeX"); }, {}, opts);
    if (!ok.augmented || !ok.receipt.verified || ok.receipt.bridge != "BridgeX" ||
        ok.augmented_prompt.find(cyber::control::kBridgeMarker) == std::string::npos ||
        !is_receipt(ok.receipt.sha256)) {
        return {};
    }

    const auto bad = cyber::control::elicit_bridge(
        kg, src, orig, orig,
        [](std::string_view) { return std::string("HallucinatedY"); }, {}, opts);
    if (bad.augmented || bad.receipt.verified || bad.augmented_prompt != orig) return {};
    return receipt_of("canary:control.bridge_elicitation", ok.receipt.sha256, bad.nodata);
}

std::string canary_experiment_receipt_validator() {
    if (!cyber::experiment::experiment_receipt_self_test_canaries()) return {};
    cyber::experiment::ExperimentReceipt r;
    r.experiment_id    = "canary:exp-receipt";
    r.hypothesis       = "canary check";
    r.metric           = "delta";
    r.direction        = "maximize";
    r.decision_rule    = "delta > 0";
    r.baseline_id      = "ctrl-v1";
    r.seeds            = {1ULL, 2ULL};
    r.kill_line        = "delta <= 0";
    r.retire_condition = cyber::experiment::RetireCondition::defaults().describe();
    r.verdict          = cyber::experiment::ExperimentVerdict::Held;
    r.verdict_reason   = "canary-pass";
    r.evidence_refs    = {"sha256:canary"};
    cyber::experiment::seal_experiment_receipt(r);
    if (!cyber::experiment::validate_experiment_receipt(r).ok) return {};
    return receipt_of("canary:experiment.receipt_validator", r.payload_sha256);
}

std::string canary_homeostatic_governor() {
    const double qnan = std::numeric_limits<double>::quiet_NaN();
    if (cyber::control::safe_clamp(qnan, 0.0, 10.0, 5.0) != 5.0) return {};

    cyber::control::WelfordScaler scaler(4);
    if (scaler.update(qnan) || scaler.count() != 0) return {};

    const auto dc = cyber::control::clamp_step_dual(1.0, qnan, 0.0, 10.0, 2.0, 0.5, 1.0, 3.0);
    if (!dc.nan_rejected) return {};

    cyber::control::FastPiController pi;
    cyber::control::ViabilitySample nan_sample;
    nan_sample.p95_latency = qnan;
    /* Without pre-tuning receipts the controller must hold frozen. */
    const auto held = pi.step(1.0, 0.0, nan_sample);
    if (held.applied || held.reason.rfind("HOLD:measurement-gate:", 0) != 0) return {};

    /* With receipts armed, a NaN viability axis must CBF-brake fail-closed. */
    cyber::control::MeasurementReceiptSet gate_ok;
    gate_ok.noise_floor         = "sha256:canary-noise";
    gate_ok.loop_delay          = "sha256:canary-delay";
    gate_ok.saturation_fraction = "sha256:canary-sat";
    gate_ok.baseline_trajectory = "sha256:canary-base";
    pi.set_measurement_receipts(gate_ok);
    const auto rec = pi.step(1.0, 0.0, nan_sample);
    if (rec.applied || !rec.cbf_braked || rec.reason.rfind("NODATA:", 0) != 0) return {};

    cyber::control::ConservativePresetBandit bandit({cyber::control::Preset{"unvalidated", 0.5, 0.05, false}});
    if (bandit.select_preset("unvalidated").ok) return {};

    cyber::control::QdProposal qd;
    if (qd.production_authorized()) return {};
    return receipt_of("canary:control.homeostatic_governor", rec.receipt_sha256,
                      std::to_string(rec.u_applied));
}

std::string canary_workspace_sheaf() {
    cyber::kg::WorkspaceSheaf s(2);
    s.set_node(cyber::kg::FileInterfaceFacts{"loop.hpp", "loop", {1, 2}});
    s.set_link(cyber::kg::InterfaceLink{"loop.hpp", "loop.hpp", "self", {{0, 1}}});
    s.set_link(cyber::kg::InterfaceLink{"loop.hpp", "loop.hpp", "self2", {{0, 0}}});
    const auto rep = s.report();
    if (!rep.exact || !rep.euler_verified || rep.dim_h1 != 1) return {};

    const auto certs = s.dual_certificates();
    if (certs.empty() || !certs.front().exact_verified ||
        !cyber::kg::verify_dual_certificate(s, certs.front())) {
        return {};
    }
    auto tampered = certs.front();
    if (tampered.cocycle_y.empty()) return {};
    tampered.cocycle_y[0] += 1;
    if (cyber::kg::verify_dual_certificate(s, tampered)) return {};
    return receipt_of("canary:kg.workspace_sheaf", rep.receipt_sha256,
                      certs.front().certificate_sha256);
}

std::string canary_sheaf_efe_forager() {
    const std::vector<cyber::sheaf_efe::SheafChunk> chunks = {
        {"a", 10, 1.0, 0.5, {"v1"}, {{"v1", 0.95}}, true, ""},
        {"b", 10, 1.0, 0.5, {"v1"}, {{"v1", 0.05}}, true, ""},
        {"c", 10, 0.8, 0.4, {"v2"}, {{"v2", 0.80}}, true, ""},
    };
    cyber::sheaf_efe::SheafEfeOptions plain_opts;
    plain_opts.token_budget = 100;
    plain_opts.beta         = 0.0;
    plain_opts.gamma        = 0.0;
    plain_opts.priced_stop  = false;
    const auto plain = cyber::sheaf_efe::select_plain(chunks, plain_opts);
    const auto zero  = cyber::sheaf_efe::select_sheaf(chunks, plain_opts);
    if (!plain.ok() || !zero.ok() || plain.serialize() != zero.serialize()) return {};

    cyber::sheaf_efe::SheafEfeOptions pen_opts = plain_opts;
    pen_opts.beta  = 2.0;
    pen_opts.gamma = 1.0;
    const auto pen = cyber::sheaf_efe::select_sheaf(chunks, pen_opts);
    if (!pen.ok() || !(pen.report.penalty > 0.0)) return {};
    return receipt_of("canary:cognitive.sheaf_efe_forager",
                      cyber::core::sha256_hex(plain.serialize()),
                      cyber::core::sha256_hex(pen.serialize()));
}

std::string canary_frontier_planner_nb_tropical() {
    if (!cyber::frontier::frontier_planner_canary()) return {};

    /* Lyndon log-sig AVX2 vs scalar parity. */
    std::vector<std::array<float, cyber::frontier::kLogSigDim>> incs(6);
    for (size_t t = 0; t < incs.size(); ++t) {
        for (size_t d = 0; d < cyber::frontier::kLogSigDim; ++d) {
            incs[t][d] = static_cast<float>((t + 1) * (d + 1)) * 0.05f;
        }
    }
    const auto s_avx = cyber::frontier::logsig_compute_path(incs, false);
    const auto s_sca = cyber::frontier::logsig_compute_path(incs, true);
    for (size_t i = 0; i < cyber::frontier::kLogSigLyndonDims; ++i) {
        if (std::fabs(s_avx.v[i] - s_sca.v[i]) > 1e-4f) return {};
    }

    /* FWHT involution: H(H(x)) == 128 * x. */
    float x[cyber::frontier::kFwhtBlockSize]{};
    float orig[cyber::frontier::kFwhtBlockSize]{};
    for (size_t i = 0; i < cyber::frontier::kFwhtBlockSize; ++i) {
        orig[i] = static_cast<float>((static_cast<int>(i) % 7) - 3) * 0.25f;
        x[i]    = orig[i];
    }
    cyber::frontier::fwht_block_128(x);
    cyber::frontier::fwht_block_128(x);
    for (size_t i = 0; i < cyber::frontier::kFwhtBlockSize; ++i) {
        if (std::fabs(x[i] - 128.0f * orig[i]) > 1e-2f) return {};
    }

    /* Spiked-BBP negative-eigenvalue assumption-violation guard. */
    const double bad_cov[4] = {-1.0, 0.0, 0.0, 1.0};
    const auto bbp = cyber::frontier::spiked_bbp_denoise(bad_cov, 2, 16);
    if (bbp.status == cyber::frontier::PlannerStatus::Ok) return {};

    /* Fisher-Rao geodesic sanity. */
    const double p[2] = {1.0, 0.0};
    const double q[2] = {0.0, 1.0};
    const double d_same = cyber::frontier::fisher_rao_distance(p, p);
    const double d_orth = cyber::frontier::fisher_rao_distance(p, q);
    if (!std::isfinite(d_same) || std::fabs(d_same) > 1e-9 ||
        !std::isfinite(d_orth) || std::fabs(d_orth - std::numbers::pi) > 1e-6) {
        return {};
    }
    return receipt_of("canary:frontier.planner_nb_tropical",
                      std::to_string(s_avx.v[9]), std::to_string(d_orth));
}

std::string canary_frontier_tempering_sampler() {
    cyber::frontier::TemperModel model;
    cyber::frontier::temper_model_init(model, 16);
    for (uint32_t i = 0; i < 16; ++i) {
        const uint64_t mask = (1ULL << i) | (1ULL << ((i + 1) % 16));
        if (!cyber::frontier::temper_add_clause(model, &mask, 1, static_cast<uint8_t>(i & 1u))) {
            return {};
        }
    }
    cyber::frontier::TemperModel unfinalized = model;
    cyber::frontier::TemperParams params;
    params.num_replicas = 4;
    params.sweeps       = 20;
    params.seed         = 0xC0FFEEULL;
    if (cyber::frontier::temper_run(unfinalized, params).ok) return {};

    if (!cyber::frontier::temper_model_finalize(model)) return {};
    const uint64_t probe_spins = 0x55AAULL;
    if (cyber::frontier::temper_energy_avx2(model, &probe_spins) !=
        cyber::frontier::temper_energy_scalar(model, &probe_spins)) {
        return {};
    }
    const auto res = cyber::frontier::temper_run(model, params);
    if (!res.ok || !is_receipt(res.receipt_sha256) || res.best_spins.empty()) return {};
    if (res.best_energy != cyber::frontier::temper_energy_scalar(model, res.best_spins.data())) {
        return {};
    }
    return receipt_of("canary:frontier.tempering_sampler", res.receipt_sha256,
                      std::to_string(res.best_energy));
}

std::string canary_bridge_procrustes_avx2() {
    constexpr uint32_t kN = 24;
    constexpr uint32_t kD = 8;
    std::vector<double> src(kN * kD, 0.0);
    std::vector<double> dst(kN * kD, 0.0);
    const double c = std::cos(0.6);
    const double s = std::sin(0.6);
    for (uint32_t i = 0; i < kN; ++i) {
        for (uint32_t j = 0; j < kD; ++j) {
            src[i * kD + j] = std::sin(0.37 * static_cast<double>(i + 1) * static_cast<double>(j + 1)) +
                              0.25 * std::cos(0.19 * static_cast<double>(i + j));
        }
        for (uint32_t j = 0; j < kD; j += 2) {
            const double x0 = src[i * kD + j];
            const double x1 = src[i * kD + j + 1];
            dst[i * kD + j]     = c * x0 - s * x1;
            dst[i * kD + j + 1] = s * x0 + c * x1;
        }
    }
    auto bt = cyber::bridge::fit_procrustes_bridge(src.data(), dst.data(), kN, kD, kD, 0.0, "canary_proc");
    if (!bt.ok || !is_receipt(bt.calibration_sha256) || !(bt.fit_residual < 1e-6)) return {};

    std::vector<float> tokens(4 * kD, 0.0f);
    for (size_t i = 0; i < tokens.size(); ++i) tokens[i] = static_cast<float>(src[i]);
    const auto p_avx = cyber::bridge::project_soft_tokens(bt, tokens.data(), 4, false);
    const auto p_sca = cyber::bridge::project_soft_tokens(bt, tokens.data(), 4, true);
    if (!p_avx.ok || !p_sca.ok || p_avx.soft_tokens.size() != p_sca.soft_tokens.size()) {
        return {};
    }
    for (size_t i = 0; i < p_avx.soft_tokens.size(); ++i) {
        if (std::fabs(p_avx.soft_tokens[i] - p_sca.soft_tokens[i]) > 1e-4f) return {};
    }

    bt.matrix[0] += 0.01;
    const auto bad = cyber::bridge::project_soft_tokens(bt, tokens.data(), 4, false);
    if (bad.ok || bad.nodata_reason != "NODATA:seal-tampered") return {};
    return receipt_of("canary:bridge.procrustes_avx2", bt.calibration_sha256,
                      bad.nodata_reason);
}

std::string canary_bridge_gw_ot_align() {
    constexpr uint32_t kN = 8;
    constexpr uint32_t kD = 4;
    std::vector<double> src(kN * kD, 0.0);
    std::vector<double> dst(kN * kD, 0.0);
    for (uint32_t i = 0; i < kN; ++i) {
        for (uint32_t j = 0; j < kD; ++j) {
            const double val =
                std::sin(0.7 * static_cast<double>(i + 1) * static_cast<double>(j + 1));
            src[i * kD + j] = val;
            dst[((i + 1) % kN) * kD + j] = val;
        }
    }
    const auto bt = cyber::bridge::fit_unbalanced_gw_bridge(
        src.data(), dst.data(), kN, kN, kD, kD, 0.05f, 2.0f, 8u, "canary_gw");
    if (!bt.ok || !is_receipt(bt.calibration_sha256) || !std::isfinite(bt.fit_residual)) {
        return {};
    }
    const auto bad = cyber::bridge::fit_unbalanced_gw_bridge(
        src.data(), dst.data(), kN, kN, kD, kD, -1.0f, 2.0f, 8u, "canary_gw_bad");
    if (bad.ok) return {};
    return receipt_of("canary:bridge.gw_ot_align", bt.calibration_sha256,
                      std::to_string(bt.fit_residual));
}

std::string canary_bridge_writeback_firewall() {
    cyber::bridge::InvariantSpec norm_inv;
    norm_inv.name         = "unit_norm";
    norm_inv.kind         = cyber::bridge::InvariantSpec::Kind::Quadratic;
    norm_inv.weights      = {1.0, 1.0};
    norm_inv.target_value = 1.0;
    norm_inv.tolerance    = 1e-12;

    cyber::bridge::PhysicsWritebackRequest ok_req;
    ok_req.producer_plane             = "model_plane";
    ok_req.judge_plane                = "physics_firewall";
    ok_req.proposed_state             = {0.6, 0.8};
    ok_req.invariants                 = {norm_inv};
    ok_req.enable_adaptive_projection = false;
    const auto ok = cyber::bridge::verify_physics_writeback(ok_req);
    if (!ok.accepted || !(ok.post_projection_max_drift <= 1e-12)) return {};

    cyber::bridge::PhysicsWritebackRequest drift_req = ok_req;
    drift_req.proposed_state              = {2.0, 2.0};
    const auto bad = cyber::bridge::verify_physics_writeback(drift_req);
    if (bad.accepted || bad.verdict != "REJECTED" ||
        bad.reason != "REJECTED:invariant-drift") {
        return {};
    }

    cyber::bridge::PhysicsWritebackRequest same_req = ok_req;
    same_req.judge_plane                 = same_req.producer_plane;
    const auto same = cyber::bridge::verify_physics_writeback(same_req);
    if (same.accepted || same.reason != "RED:PRODUCER_IS_JUDGE") return {};
    return receipt_of("canary:bridge.writeback_firewall", ok.verdict_sha256,
                      bad.verdict_sha256);
}

std::string resolve_tier_a_gguf_path() {
    if (const char* env = std::getenv("CYBER_LLAMA_CANARY_GGUF");
        env != nullptr && env[0] != '\0') {
        return env;
    }
    std::error_code ec;
    std::vector<std::filesystem::path> candidates;
    if (const char* home = std::getenv("HOME"); home != nullptr && home[0] != '\0') {
        const std::string home_str(home);
        candidates.emplace_back(
            home_str + "/.lmstudio/models/lmstudio-community/"
                       "LFM2.5-1.2B-Instruct-GGUF/LFM2.5-1.2B-Instruct-Q8_0.gguf");
        candidates.emplace_back(
            home_str + "/gpt4all/resources/nomic-embed-text-v1.5.f16.gguf");
    }
    for (const auto& candidate : candidates) {
        ec.clear();
        if (std::filesystem::is_regular_file(candidate, ec) && !ec) {
            return candidate.string();
        }
    }
    return {};
}

std::string canary_bridge_tier_a_libllama() {
    const std::string gguf_path = resolve_tier_a_gguf_path();
    if (gguf_path.empty()) {
        set_tier_a_probe_reason("NODATA:tier-a-model-absent");
        return {};
    }

    cyber::control::DlLlamaApi api;
    if (!api.load() || !api.all_required_bound()) {
        const std::string err = api.error().empty()
                                    ? std::string("NODATA:tier-a-libllama-unavailable")
                                    : api.error();
        set_tier_a_probe_reason(err);
        return {};
    }
    const cyber::control::TierAProbeResult probe =
        cyber::control::run_tier_a_model_probe(api, gguf_path, 128);
    if (!probe.ok) {
        set_tier_a_probe_reason(probe.error.empty() ? "NODATA:tier-a-probe-failed"
                                                    : probe.error);
        return {};
    }
    set_tier_a_probe_reason("NODATA:tier-a-probe-not-requested");
    return probe.receipt_sha256();
}

std::string canary_bridge_metrology_judge() {
    std::vector<cyber::metrology::BridgeEvalSample> samples;
    samples.reserve(20);
    for (int i = 0; i < 20; ++i) {
        cyber::metrology::BridgeEvalSample s;
        s.id             = "s" + std::to_string(i);
        s.correct_real   = true;
        s.confidence     = 1.0;
        s.pred_score     = 1.0;
        s.conformal_q    = 0.1;
        s.observed_score = 1.0;
        s.rms_ratio      = 1.0;
        s.overhead_ms    = 0.1;
        samples.push_back(std::move(s));
    }

    cyber::metrology::BridgeCertifyConfig cfg;
    cfg.bridge_id      = "canary_bridge";
    cfg.producer_plane = "model_plane";
    cfg.judge_plane    = "metrology_plane";
    const auto good = cyber::metrology::certify_bridge(cfg, samples);
    if (good.verdict != "CERTIFIED" || !is_receipt(good.receipt_sha256)) return {};

    cfg.judge_plane = cfg.producer_plane;
    const auto same = cyber::metrology::certify_bridge(cfg, samples);
    if (same.verdict != "RED:PRODUCER_IS_JUDGE") return {};
    return receipt_of("canary:bridge.metrology_judge", good.receipt_sha256,
                      same.receipt_sha256);
}

std::string canary_cognitive_knowledge_mobilizer() {
    cyber::mobilize::EvidenceSpan sp;
    sp.source      = "doc:canary";
    sp.text        = "alpha beta";
    sp.has_offsets = true;
    sp.lo          = 0;
    sp.len         = 10;
    sp.rights      = cyber::mobilize::Rights::Permissive;
    sp.freshness   = cyber::mobilize::Freshness::Current;
    const auto pkt = cyber::mobilize::pack_evidence(cyber::mobilize::ContractMode::Structured, 1024, {sp},
                                        "alpha?", "alpha");
    if (cyber::mobilize::check_packet(pkt) != cyber::mobilize::Defect::None) return {};

    cyber::mobilize::Answer bad;
    bad.family               = "answer";
    bad.candidate.text       = "unsupported claim";
    bad.candidate.constraint = cyber::mobilize::Constraint::Claim;
    const auto defect = cyber::mobilize::close_answer(bad, pkt);
    if (!cyber::mobilize::defect_is_red(defect)) return {};
    return receipt_of("canary:cognitive.knowledge_mobilizer", pkt.digest,
                      cyber::mobilize::defect_name(defect));
}

std::string canary_cognitive_dual_mode_chat() {
    cyber::control::TurnStateMachine sm(cyber::control::TurnMode::ChatFast);
    if (sm.stage() != cyber::control::TurnStage::S1_Classify) return {};

    const auto bad = sm.advance_to(cyber::control::TurnStage::S5_Verify);
    if (bad.ok || bad.reason.rfind("RED:invalid-turn-transition:", 0) != 0 ||
        sm.stage() != cyber::control::TurnStage::S1_Classify) {
        return {};
    }
    const cyber::control::TurnStage seq[] = {
        cyber::control::TurnStage::S2_Forage,
        cyber::control::TurnStage::S3_Compile,
        cyber::control::TurnStage::S4_Execute,
        cyber::control::TurnStage::S5_Verify,
        cyber::control::TurnStage::S3_Compile,
        cyber::control::TurnStage::S4_Execute,
        cyber::control::TurnStage::S5_Verify,
        cyber::control::TurnStage::S6_Consolidate,
        cyber::control::TurnStage::S7_Compact,
        cyber::control::TurnStage::S1_Classify,
    };
    for (const auto st : seq) {
        if (!sm.advance_to(st).ok) return {};
    }
    return receipt_of("canary:cognitive.dual_mode_chat", bad.reason,
                      std::to_string(sm.history().size()));
}

std::string canary_frontier_dm_vne() {
    constexpr uint32_t kD = 8;
    cyber::frontier::DensityBeliefState single;
    single.rank = 2;
    single.dim  = kD;
    single.psi_re.assign(2 * kD, 0.0);
    single.psi_im.assign(2 * kD, 0.0);
    single.psi_re[0]      = 1.0;
    single.psi_re[kD + 1] = 1.0;
    single.weights        = {0.7, 0.3};

    cyber::frontier::DensityBeliefState dup;
    dup.rank = 9;
    dup.dim  = kD;
    dup.psi_re.assign(9 * kD, 0.0);
    dup.psi_im.assign(9 * kD, 0.0);
    dup.weights.assign(9, 0.0);
    for (uint32_t k = 0; k < 8; ++k) {
        dup.psi_re[static_cast<size_t>(k) * kD] = 1.0;
        dup.weights[k]                          = 0.7 / 8.0;
    }
    dup.psi_re[8 * kD + 1] = 1.0;
    dup.weights[8]         = 0.3;

    const auto s1 = cyber::frontier::von_neumann_entropy(single);
    const auto s8 = cyber::frontier::von_neumann_entropy(dup);
    if (!s1.ok || !s8.ok || std::fabs(s8.entropy - s1.entropy) >= 1e-5 ||
        !(s8.shannon_entropy > s1.shannon_entropy + 0.5)) {
        return {};
    }
    return receipt_of("canary:frontier.dm_vne", std::to_string(s1.entropy),
                      std::to_string(s8.entropy));
}

std::string canary_frontier_sb_qubo() {
    constexpr uint32_t kN = 24;
    cyber::frontier::SbProblem p;
    p.n = kN;
    p.J.assign(static_cast<size_t>(kN) * kN, 0.0f);
    p.h.assign(kN, 0.0f);
    uint64_t rng = 0xCAFEBABE1234ULL;
    auto next_sgn = [&rng]() {
        rng += 0x9e3779b97f4a7c15ULL;
        uint64_t z = rng;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        z ^= (z >> 31);
        return (z & 1ULL) ? 1.0f : -1.0f;
    };
    for (uint32_t i = 0; i < kN; ++i) {
        const uint32_t j = (i + 1) % kN;
        p.J[static_cast<size_t>(i) * kN + j] -= 1.5f;
        p.J[static_cast<size_t>(j) * kN + i] -= 1.5f;
        const uint32_t c = (i + 5) % kN;
        const float wc   = (i & 1u) ? 0.9f : -0.9f;
        p.J[static_cast<size_t>(i) * kN + c] += wc;
        p.J[static_cast<size_t>(c) * kN + i] += wc;
        p.h[i] = 0.05f * next_sgn();
    }

    double dsb_sum = 0.0;
    double gr_sum  = 0.0;
    for (uint64_t s = 1; s <= 12; ++s) {
        cyber::frontier::SbConfig cfg;
        cfg.variant = cyber::frontier::SbVariant::Discrete;
        cfg.steps   = 500;
        cfg.seed    = 1000ULL + s;
        const auto dr = cyber::frontier::sb_solve(p, cfg);
        const auto gr = cyber::frontier::sb_greedy_descent(p, 1000ULL + s, 1u);
        if (!dr.ok || !gr.ok) return {};
        if (std::fabs(dr.best_energy - cyber::frontier::sb_ising_energy(p, dr.best_spins)) > 1e-6) {
            return {};
        }
        dsb_sum += dr.best_energy;
        gr_sum  += gr.best_energy;
    }
    if (!(dsb_sum < gr_sum)) return {};
    return receipt_of("canary:frontier.sb_qubo", std::to_string(dsb_sum),
                      std::to_string(gr_sum));
}

std::string canary_frontier_lorentz_index() {
    double a[16]{};
    double b[16]{};
    a[0] = 1.0;
    b[1] = 1e-8;
    b[0] = std::sqrt(1.0 + b[1] * b[1]);
    const double d_tiny = cyber::frontier::lorentz_distance_double(a, b, 1.0);
    if (!std::isfinite(d_tiny) || std::isnan(d_tiny) ||
        !(d_tiny > 0.5e-8 && d_tiny < 2.0e-8)) {
        return {};
    }

    std::vector<cyber::frontier::LorentzPoint16> pts(4);
    pts[0] = cyber::frontier::lorentz_origin(1.0f);
    for (size_t i = 1; i < pts.size(); ++i) {
        pts[i].x[1] = static_cast<float>(i) * 0.5f;
        cyber::frontier::project_to_lorentz(pts[i], 1.0f);
        if (cyber::frontier::lorentz_manifold_error(pts[i], 1.0f) > 1e-5) return {};
    }
    cyber::frontier::LorentzIndex index;
    if (!index.build(pts, 1.0f)) return {};
    const auto nn = index.query_knn(pts[0], 2);
    if (nn.size() != 2 || nn[0].id != 0) return {};
    return receipt_of("canary:frontier.lorentz_index", std::to_string(d_tiny),
                      std::to_string(nn[0].distance));
}

std::string canary_reason_causal_engine() {
    cyber::reason::ReasoningGraph g;
    g.add_named_edge("x", "m", "causes", 950000, "canary", 1);
    g.add_named_edge("m", "y", "causes", 950000, "canary", 2);
    g.set_node_value("x", 1.0);
    g.set_structural_eq("m", 0.0, {{"x", 2.0}});
    g.set_structural_eq("y", 0.0, {{"m", 3.0}});

    const auto ded = g.deduce("x", "causes");
    if (ded.status != cyber::reason::ReasonStatus::Ok || ded.chain.empty()) return {};
    if (!g.verify_certificate(ded).valid) return {};

    auto tampered = ded;
    tampered.answer = "forged";
    if (g.verify_certificate(tampered).valid) return {};

    const auto iv = g.do_intervene("x", 4.0, "y");
    if (iv.status != cyber::reason::ReasonStatus::Ok) return {};
    if (!std::isfinite(iv.interventional_value) ||
        std::fabs(iv.interventional_value - 24.0) > 1e-6) {
        return {};
    }
    return receipt_of("canary:reason.causal_engine", ded.cert_sha256, iv.cert_sha256,
                      std::to_string(iv.interventional_value));
}

std::string canary_physics_syntergic_ghrr() {
    cyber::synfield::FieldConfig cfg;
    cfg.n = 64;
    cfg.deg = 4;
    cfg.a = 0.15f;
    cfg.iters = 4;
    std::vector<float> s(cfg.n, 0.0f);
    std::vector<float> u(cfg.n, 0.0f);
    for (uint32_t i = 0; i < cfg.n; ++i) {
        s[i] = std::sin(0.2f * static_cast<float>(i));
        u[i] = 0.1f * std::cos(0.1f * static_cast<float>(i));
    }
    const std::size_t sc_len = cyber::synfield::field_scratch_floats(cfg.n);
    std::vector<float> out_s(cfg.n, 0.0f), out_a(cfg.n, 0.0f), scratch(sc_len, 0.0f);
    cyber::synfield::FieldMetrics ms, ma;
    if (cyber::synfield::field_step_scalar(cfg, s.data(), u.data(), nullptr, nullptr,
                                           out_s.data(), scratch.data(), &ms) != 0) {
        return {};
    }
    if (cyber::synfield::field_step_avx2(cfg, s.data(), u.data(), nullptr, nullptr,
                                         out_a.data(), scratch.data(), &ma) != 0) {
        return {};
    }
    double max_diff = 0.0;
    for (uint32_t i = 0; i < cfg.n; ++i) {
        const double d = std::fabs(static_cast<double>(out_s[i]) - static_cast<double>(out_a[i]));
        if (d > max_diff) max_diff = d;
    }
    if (!std::isfinite(max_diff) || max_diff > 1e-4) return {};

    const auto ha = cyber::ghrr::encode_symbol("canary_A", 32);
    const auto hb = cyber::ghrr::encode_symbol("canary_B", 32);
    const auto hab = cyber::ghrr::bind(ha, hb);
    const auto hba = cyber::ghrr::bind(hb, ha);
    const double comm_sim = cyber::ghrr::similarity(hab, hba);
    if (!std::isfinite(comm_sim) || comm_sim > 0.99) return {};

    const auto plaq_ok =
        cyber::ghrr::compute_plaquette_holonomy(ha, hb, cyber::ghrr::dagger(hab), 1e-3);
    if (!plaq_ok.consistent) return {};
    return receipt_of("canary:physics.syntergic_ghrr", std::to_string(max_diff),
                      std::to_string(comm_sim), std::to_string(plaq_ok.frobenius_error));
}

std::string canary_control_recursive_engine() {
    const cyber::recursive::LatentState init = {1.0, 0.5, -0.5, 0.25};
    auto step = [](const cyber::recursive::LatentState& prev, std::uint32_t) {
        cyber::recursive::LatentState next = prev;
        for (double& v : next) v *= 0.5;
        return next;
    };
    cyber::recursive::RecursionBudget b0;
    b0.max_depth = 0;
    const auto r0 = cyber::recursive::run_recursive_latent_settle(init, b0, step);
    if (!r0.telemetry.flat_control || r0.rounds_run != 0) return {};

    cyber::recursive::RecursionBudget b3;
    b3.max_depth = 3;
    const auto r3 = cyber::recursive::run_recursive_latent_settle(init, b3, step);
    if (r3.telemetry.flat_control || r3.rounds_run == 0 || r3.final_state == init) return {};

    const std::vector<cyber::recursive::RepoFileUnit> files = {
        {"a.hpp", "struct AbiTest { int x; };\n", "a", {}},
        {"b.hpp", "struct AbiTest { double x; double y; };\n", "b", {}},
    };
    const auto sheaf = cyber::recursive::run_fractal_sheaf_decompose(files, "AbiTest", b3);
    if (sheaf.total_h1_obstructions == 0 && sheaf.conflicts.empty()) return {};
    return receipt_of("canary:control.recursive_engine", r3.telemetry.receipt_sha256,
                      sheaf.telemetry.receipt_sha256,
                      std::to_string(sheaf.conflicts.size()));
}

std::string canary_frontier_superposition() {
    namespace fr = cyber::frontier;
    fr::Hypothesis h[2] = {
        {1ULL, 1.0, 0.0, 0.0, 1.0},
        {2ULL, 0.9, fr::kSuperpositionPi, 0.0, 1.0},
    };
    const double coupling[4] = {0.0, 0.0, 0.0, fr::kSuperpositionPi};
    fr::SuperpositionConfig cfg;
    cfg.k = 2;

    fr::SuperpositionResult coh{};
    fr::SuperpositionResult sca{};
    if (fr::collapse_superposition(h, 2, coupling, cfg, &coh) != 0) return {};
    if (fr::collapse_superposition_scalar(h, 2, coupling, cfg, &sca) != 0) return {};
    if (!coh.finite || !sca.finite || coh.selected_index != 1 ||
        sca.selected_index != 1) {
        return {};
    }
    if (std::fabs(coh.raw_weights[0] - 0.01) > 1.0e-12 ||
        std::fabs(coh.raw_weights[1] - 3.61) > 1.0e-12) {
        return {};
    }
    for (uint32_t m = 0; m < 2; ++m) {
        if (std::fabs(coh.raw_weights[m] - sca.raw_weights[m]) > 1.0e-12) return {};
    }

    /* Matched incoherent control: the larger amplitude must win. */
    cfg.use_interference = false;
    fr::SuperpositionResult inc{};
    if (fr::collapse_superposition(h, 2, coupling, cfg, &inc) != 0) return {};
    if (!inc.finite || inc.selected_index != 0 || inc.selected_index == coh.selected_index) {
        return {};
    }
    if (std::fabs(inc.raw_weights[0] - 1.0) > 1.0e-15 ||
        std::fabs(inc.raw_weights[1] - 0.81) > 1.0e-15) {
        return {};
    }

    /* Cut-wire: zeroing the phase collapses the interference selection. */
    cfg.use_interference = true;
    fr::Hypothesis hz[2] = {h[0], h[1]};
    hz[1].phase = 0.0;
    fr::SuperpositionResult flat{};
    if (fr::collapse_superposition(hz, 2, coupling, cfg, &flat) != 0) return {};
    if (!flat.finite || flat.selected_index != 0 || flat.selected_index == coh.selected_index) {
        return {};
    }

    /* Finite guard must reject NaN amplitude and leave finite=false. */
    fr::Hypothesis bad[1] = {{9ULL, std::nan(""), 0.0, 0.0, 1.0}};
    fr::SuperpositionResult rej{};
    if (fr::collapse_superposition(bad, 1, nullptr, cfg, &rej) >= 0 || rej.finite) return {};

    return receipt_of("canary:frontier.superposition",
                      std::to_string(coh.selected_index),
                      std::to_string(inc.selected_index),
                      std::to_string(flat.selected_index));
}

std::string canary_frontier_mi_coupling() {
    namespace fr = cyber::frontier;
    constexpr size_t kN = 256;
    std::vector<int32_t> a(kN);
    std::vector<int32_t> b(kN);
    std::vector<double> features(kN * 3);
    for (size_t i = 0; i < kN; ++i) {
        const int32_t x = static_cast<int32_t>(i & 1u);
        a[i] = x;
        b[i] = x ^ 1;
        features[i * 3 + 0] = static_cast<double>(x);
        features[i * 3 + 1] = static_cast<double>(x ^ 1);
        uint64_t z = static_cast<uint64_t>(i) * 0x9e3779b97f4a7c15ULL + 17ULL;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        z ^= z >> 31;
        features[i * 3 + 2] = static_cast<double>(z & 1ULL);
    }

    double mi = -1.0;
    double nmi = -1.0;
    if (fr::mutual_information_discrete(a.data(), b.data(), kN, 2, 2, &mi, &nmi) != 0) {
        return {};
    }
    if (!std::isfinite(mi) || !std::isfinite(nmi) ||
        std::fabs(mi - 1.0) > 1.0e-12 || std::fabs(nmi - 1.0) > 1.0e-12) {
        return {};
    }

    fr::MiCouplingConfig cfg;
    cfg.bins = 2;
    cfg.max_features = 8;
    cfg.normalize = false;
    cfg.zero_epsilon = 1.0e-12;
    fr::MiCouplingResult base{};
    if (fr::compute_mi_coupling(features.data(), kN, 3, cfg, &base) != 0) return {};
    if (!base.finite || base.pairs.size() != 3 || base.nnz == 0) return {};
    const fr::MiPair* xor_pair = nullptr;
    for (const auto& p : base.pairs) {
        if (p.i == 0 && p.j == 1) xor_pair = &p;
    }
    if (xor_pair == nullptr || std::fabs(xor_pair->mi - 1.0) > 1.0e-12 ||
        std::fabs(xor_pair->nmi - 1.0) > 1.0e-12) {
        return {};
    }

    /* Cut-wire: zeroing the coupled column removes its MI signal. */
    std::vector<double> zeroed = features;
    for (size_t i = 0; i < kN; ++i) zeroed[i * 3 + 1] = 0.0;
    fr::MiCouplingResult cut{};
    if (fr::compute_mi_coupling(zeroed.data(), kN, 3, cfg, &cut) != 0) return {};
    if (!cut.finite || cut.nnz >= base.nnz) return {};
    bool cut_zero = false;
    for (const auto& p : cut.pairs) {
        if (p.i == 0 && p.j == 1 && p.mi == 0.0 && p.nmi == 0.0) cut_zero = true;
    }
    if (!cut_zero) return {};

    /* Verifier agreement on identical verdict streams: agreement 1, MI 2 bits. */
    std::vector<int32_t> va(kN);
    for (size_t i = 0; i < kN; ++i) va[i] = static_cast<int32_t>(i % 4);
    double agree = -1.0;
    double agree_mi = -1.0;
    if (fr::verifier_agreement_score(va.data(), va.data(), kN, 4, &agree, &agree_mi) != 0) {
        return {};
    }
    if (std::fabs(agree - 1.0) > 1.0e-12 || std::fabs(agree_mi - 2.0) > 1.0e-9) return {};

    /* Invalid arguments fail closed and zero outputs. */
    double bad_mi = 7.0;
    double bad_nmi = 7.0;
    if (fr::mutual_information_discrete(nullptr, b.data(), kN, 2, 2, &bad_mi, &bad_nmi) >= 0 ||
        bad_mi != 0.0 || bad_nmi != 0.0) {
        return {};
    }

    return receipt_of("canary:frontier.mi_coupling", std::to_string(mi),
                      std::to_string(agree_mi), std::to_string(cut.nnz));
}

std::string canary_control_adaptive_intelligence_tuner() {
    const cyber::TuneEnvelope env;
    if (!cyber::tune_envelope_valid(env)) return {};

    cyber::TuneObservation good;
    good.ok = true;
    good.latency_ms = 100.0;
    good.quality = 0.9;
    good.kl = 0.02;
    good.norm_ratio = 1.05;
    good.rss_mib = 10.0;
    good.vram_used_fraction = 0.1;
    good.acceptance_rate = 0.8;
    good.entropy = 1.0;

    /* Unsafe observation must fail closed to the minimum corner. */
    cyber::TuneState unsafe_state;
    unsafe_state.model_id = "canary";
    unsafe_state.steps = 3;
    unsafe_state.quality_ema = 0.4;
    unsafe_state.latency_ema = 100.0;
    unsafe_state.loops = env.loops_max;
    unsafe_state.beta = env.contrast_beta_max;
    unsafe_state.context_tokens = env.context_tokens_max;
    unsafe_state.parallel = env.parallel_max;
    cyber::TuneObservation bad = good;
    bad.kl = env.max_kl + 1.0;
    const cyber::TuneDecision cut = cyber::tune_step(unsafe_state, bad, env);
    if (cut.safe || !cut.fail_closed || cut.loops != env.loops_min ||
        cut.contrast_beta != env.contrast_beta_min ||
        cut.context_tokens != env.context_tokens_min || cut.parallel != env.parallel_min ||
        unsafe_state.violations != 1 || unsafe_state.loops != env.loops_min) {
        return {};
    }

    /* Improving scenario: deadband exceeded with headroom raises depth/breadth. */
    cyber::TuneState st;
    st.model_id = "canary";
    st.steps = 1;
    st.quality_ema = 0.1;
    st.latency_ema = 100.0;
    st.loops = env.loops_min;
    st.beta = env.contrast_beta_min;
    st.context_tokens = env.context_tokens_min;
    st.parallel = env.parallel_min;
    const cyber::TuneDecision up = cyber::tune_step(st, good, env);
    if (!up.safe || up.fail_closed || up.loops < env.loops_min + 1 ||
        up.parallel < env.parallel_min + 1 || st.quality_ema <= 0.1 ||
        st.violations != 0) {
        return {};
    }

    /* Persistence round-trip. */
    const std::string line = cyber::tune_state_to_jsonl(st);
    cyber::TuneState back;
    if (!cyber::tune_state_from_jsonl(line, &back)) return {};
    if (back.model_id != st.model_id || back.steps != st.steps ||
        back.quality_ema != st.quality_ema || back.latency_ema != st.latency_ema ||
        back.beta != st.beta || back.loops != st.loops ||
        back.context_tokens != st.context_tokens || back.parallel != st.parallel ||
        back.violations != st.violations) {
        return {};
    }

    return receipt_of("canary:control.adaptive_intelligence_tuner",
                      std::to_string(cut.loops), std::to_string(up.loops),
                      std::to_string(up.parallel));
}

std::string canary_frontier_tensor_train_mps() {
    const cyber::frontier::MpsKvSeamCanaryResult result =
        cyber::frontier::mps_kv_seam_canary();
    /* Canary covers only the harness TT-SVD MPS probe. The production
     * MPS-KV/CKV2 seam stays a separate typed NODATA capability entry. */
    if (!result.ok || !result.tt.ok) return {};
    return result.tt.artifact_sha256;
}

std::string canary_control_quiet_hours_dev_mode() {
    if (!cyber::router::is_quiet_hours_local(22u, 21u, 9u)) return {};
    if (cyber::router::is_quiet_hours_local(14u, 21u, 9u)) return {};
    if (cyber::router::is_quiet_hours_local(9u, 21u, 9u)) return {};
    if (!cyber::router::is_quiet_hours_local(25u, 21u, 9u)) return {};

    const char* old = std::getenv("CYBER_LLAMA_DEV_MODE");
    const bool had = old != nullptr;
    const std::string saved = had ? old : "";
    ::setenv("CYBER_LLAMA_DEV_MODE", "1", 1);
    const bool on = cyber::router::quiet_hours_dev_mode_active();
    ::setenv("CYBER_LLAMA_DEV_MODE", "0", 1);
    const bool off = cyber::router::quiet_hours_dev_mode_active();
    if (had) {
        ::setenv("CYBER_LLAMA_DEV_MODE", saved.c_str(), 1);
    } else {
        ::unsetenv("CYBER_LLAMA_DEV_MODE");
    }
    if (!on || off) return {};
    return receipt_of("canary:control.quiet_hours_dev_mode",
                      std::to_string(on ? 1 : 0), std::to_string(off ? 1 : 0));
}

/* Plan 47 / R58: real cyber::geometry calls on deterministic fixtures.
 * Covers rank-r spectral geometry + zeroed-dimension cut-wire, sphere
 * intrinsic dimension, known principal-angle rotation, bivector antisymmetry,
 * causal cone reachability, active-vs-gauge DOF budget and NaN fail-closure. */
std::string canary_geometry_dimensionality() {
    using namespace cyber::geometry;
    constexpr double kPi = 3.141592653589793238462643383279502884;

    /* 1. Rank-4 matrix embedded in 16D: orthogonal sinusoids -> 4 equal modes. */
    constexpr size_t n = 96;
    constexpr size_t d = 16;
    std::vector<double> x(n * d, 0.0);
    for (size_t i = 0; i < n; ++i) {
        const double t = (static_cast<double>(i) + 0.5) / static_cast<double>(n);
        for (size_t j = 0; j < 4; ++j) {
            x[i * d + j] = std::cos(2.0 * kPi * static_cast<double>(j + 1) * t);
        }
    }
    const SpectralSummary s = compute_spectral_summary(x.data(), n, d, 4, nullptr);
    if (!s.valid || s.rank != 4 || s.effective_rank < 1.0 ||
        s.effective_rank > 4.0 + 1e-6 || s.stable_rank < 1.0 ||
        s.stable_rank > 4.0 + 1e-6 || s.participation_ratio < 1.0 ||
        s.participation_ratio > 4.0 + 1e-6 || s.explained_energy < 1.0 - 1e-6) {
        return {};
    }
    /* Cut-wire CW_47_01: zeroing one rank-carrying dimension drops rank 4->3. */
    std::vector<double> x_cut = x;
    for (size_t i = 0; i < n; ++i) x_cut[i * d + 0] = 0.0;
    const SpectralSummary s_cut =
        compute_spectral_summary(x_cut.data(), n, d, 4, nullptr);
    if (!s_cut.valid || s_cut.rank != 3 || s_cut.rank >= s.rank ||
        !(s_cut.effective_rank < s.effective_rank - 0.5)) {
        return {};
    }

    /* 2. Sphere S^2 embedded in 64D: TwoNN intrinsic dimension ~2. */
    constexpr size_t sphere_n = 500;
    constexpr size_t sphere_d = 64;
    std::vector<double> sphere(sphere_n * sphere_d, 0.0);
    uint64_t rng = 0x243F6A8885A308D3ULL;
    auto splitmix = [&rng]() {
        uint64_t z = (rng += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    };
    auto uniform01 = [&splitmix]() {
        return static_cast<double>(splitmix() >> 11) * (1.0 / 9007199254740992.0);
    };
    auto normal01 = [&uniform01]() {
        double u1 = uniform01();
        if (u1 < 1e-300) u1 = 1e-300;
        const double u2 = uniform01();
        return std::sqrt(-2.0 * std::log(u1)) * std::cos(2.0 * kPi * u2);
    };
    for (size_t i = 0; i < sphere_n; ++i) {
        const double g0 = normal01();
        const double g1 = normal01();
        const double g2 = normal01();
        const double nrm = std::sqrt(g0 * g0 + g1 * g1 + g2 * g2);
        if (!(nrm > 0.0)) return {};
        sphere[i * sphere_d + 0] = g0 / nrm;
        sphere[i * sphere_d + 1] = g1 / nrm;
        sphere[i * sphere_d + 2] = g2 / nrm;
    }
    const IntrinsicDimensionResult sphere_dim =
        intrinsic_dimension_twonn(sphere.data(), sphere_n, sphere_d);
    if (!sphere_dim.valid || sphere_dim.estimate < 1.5 ||
        sphere_dim.estimate > 2.8) {
        return {};
    }

    /* 3. Known principal-angle rotation theta=0.4 rad in one plane. */
    constexpr size_t pa_d = 4;
    constexpr size_t pa_k = 2;
    constexpr double theta = 0.4;
    std::vector<double> q1(pa_d * pa_k, 0.0);
    std::vector<double> q2(pa_d * pa_k, 0.0);
    q1[0 * pa_k + 0] = 1.0;
    q1[1 * pa_k + 1] = 1.0;
    q2[0 * pa_k + 0] = std::cos(theta);
    q2[2 * pa_k + 0] = std::sin(theta);
    q2[1 * pa_k + 1] = 1.0;
    const PrincipalAngles pa =
        principal_angles(q1.data(), pa_d, pa_k, q2.data(), pa_k, true);
    if (!pa.valid || pa.k != 2 ||
        std::fabs(pa.max_principal_angle - theta) > 1e-6 ||
        std::fabs(pa.grassmann_distance - theta) > 1e-6 ||
        pa.max_principal_angle > kPi * 0.5 + 1e-9) {
        return {};
    }

    /* 4. Bivector antisymmetry + plane energy conservation + skew cut-wire. */
    constexpr size_t bd = 4;
    std::vector<double> a(bd * bd, 0.0);
    a[0 * bd + 1] = 0.7;
    a[1 * bd + 0] = -0.7;
    a[2 * bd + 3] = 0.3;
    a[3 * bd + 2] = -0.3;
    a[0 * bd + 2] = 0.5;
    a[2 * bd + 0] = 0.5;
    const BivectorCoupling bc = bivector_coupling(a.data(), bd);
    if (!bc.valid || bc.k != bd || bc.pairwise_plane_energy.size() != 6) return {};
    double plane_sum = 0.0;
    for (size_t i = 0; i < bd; ++i) {
        if (std::fabs(bc.skew[i * bd + i]) > 1e-12) return {};
        for (size_t j = 0; j < bd; ++j) {
            if (std::fabs(bc.skew[i * bd + j] + bc.skew[j * bd + i]) > 1e-12) {
                return {};
            }
        }
    }
    for (const double e : bc.pairwise_plane_energy) plane_sum += e;
    if (std::fabs(plane_sum - bc.skew_frobenius * bc.skew_frobenius) > 1e-9 ||
        !(bc.symmetric_frobenius > 0.0) || !(bc.skew_fraction > 0.0) ||
        !(bc.skew_fraction < 1.0)) {
        return {};
    }
    /* Cut-wire CW_47_04: symmetrizing A zeroes skew energy, keeps symmetric. */
    std::vector<double> a_sym(bd * bd, 0.0);
    for (size_t i = 0; i < bd; ++i) {
        for (size_t j = 0; j < bd; ++j) {
            a_sym[i * bd + j] = 0.5 * (a[i * bd + j] + a[j * bd + i]);
        }
    }
    const BivectorCoupling bc_sym = bivector_coupling(a_sym.data(), bd);
    if (!bc_sym.valid || bc_sym.skew_frobenius > 1e-12 ||
        std::fabs(bc_sym.symmetric_frobenius - bc.symmetric_frobenius) > 1e-9) {
        return {};
    }
    for (const double e : bc_sym.pairwise_plane_energy) {
        if (e > 1e-12) return {};
    }

    /* 5. Causal cone: cycle 0->1->2->0 plus component 3->4; edge cut shrinks. */
    constexpr size_t cn = 5;
    std::vector<double> adj(cn * cn, 0.0);
    adj[0 * cn + 1] = 1.0;
    adj[1 * cn + 2] = 1.0;
    adj[2 * cn + 0] = 1.0;
    adj[3 * cn + 4] = 1.0;
    std::vector<uint8_t> reach;
    if (!causal_cone(adj.data(), cn, 0, reach) || reach.size() != cn) return {};
    if (reach[0] != 1 || reach[1] != 1 || reach[2] != 1 || reach[3] != 0 ||
        reach[4] != 0) {
        return {};
    }
    std::vector<uint8_t> reach3;
    if (!causal_cone(adj.data(), cn, 3, reach3) || reach3[3] != 1 ||
        reach3[4] != 1 || reach3[0] != 0) {
        return {};
    }
    adj[1 * cn + 2] = 0.0;
    std::vector<uint8_t> reach_cut;
    if (!causal_cone(adj.data(), cn, 0, reach_cut) || reach_cut[2] != 0 ||
        reach_cut[1] != 1) {
        return {};
    }
    size_t reach_count = 0;
    for (const uint8_t v : reach) reach_count += (v != 0) ? 1u : 0u;
    size_t cut_count = 0;
    for (const uint8_t v : reach_cut) cut_count += (v != 0) ? 1u : 0u;

    /* 6. DOF budget: orthogonal 2D data, readout keeps dim 0 -> 50/50 split. */
    const double xd[4 * 2] = {-1.0, -1.0, 1.0, 1.0,
                              -1.0, 1.0,  1.0, -1.0};
    const double w[2] = {1.0, 0.0}; /* readout keeps dim 0 only */
    const DofBudget db = compute_dof_budget(xd, 4, 2, w, 1);
    if (!db.valid || db.active_dim != 1 ||
        std::fabs(db.active_fraction - 0.5) > 1e-9 ||
        std::fabs(db.gauge_fraction - 0.5) > 1e-9 ||
        std::fabs(db.active_fraction + db.gauge_fraction - 1.0) > 1e-9) {
        return {};
    }
    /* Cut-wire CW_47_07: data in readout row-space vs orthogonal flips 1/0 -> 0/1. */
    const double x_active[4 * 2] = {-1.0, 0.0, 1.0, 0.0, -1.0, 0.0, 1.0, 0.0};
    const DofBudget db_active = compute_dof_budget(x_active, 4, 2, w, 1);
    if (!db_active.valid || std::fabs(db_active.active_fraction - 1.0) > 1e-9 ||
        std::fabs(db_active.gauge_fraction) > 1e-9) {
        return {};
    }
    const double x_orth[4 * 2] = {0.0, -1.0, 0.0, 1.0, 0.0, -1.0, 0.0, 1.0};
    const DofBudget db_orth = compute_dof_budget(x_orth, 4, 2, w, 1);
    if (!db_orth.valid || std::fabs(db_orth.active_fraction) > 1e-9 ||
        std::fabs(db_orth.gauge_fraction - 1.0) > 1e-9) {
        return {};
    }

    /* 7. NaN fails closed with a typed NODATA reason. */
    const double x_bad[4] = {1.0, std::numeric_limits<double>::quiet_NaN(), 2.0, 3.0};
    const SpectralSummary s_bad = compute_spectral_summary(x_bad, 2, 2, 2, nullptr);
    if (s_bad.valid || s_bad.nodata.rfind("NODATA:", 0) != 0) return {};

    return receipt_of("canary:geometry.dimensionality",
                      std::to_string(s.rank), std::to_string(s_cut.rank),
                      std::to_string(sphere_dim.points_used),
                      std::to_string(pa.k), std::to_string(bc.k),
                      std::to_string(reach_count), std::to_string(cut_count),
                      std::to_string(db.active_dim));
}

} // namespace

int run_frontier_canaries(bool include_tier_a_libllama) {
    struct Entry {
        std::string_view id;
        std::string (*fn)();
    };
    const Entry table[] = {
        {"belief.state",                 canary_belief_state},
        {"repair.clause_mask",           canary_repair_clause_mask},
        {"verify.energy_vector",         canary_verify_energy_vector},
        {"control.bridge_elicitation",   canary_bridge_elicitation},
        {"experiment.receipt_validator", canary_experiment_receipt_validator},
        {"control.homeostatic_governor", canary_homeostatic_governor},
        {"kg.workspace_sheaf",           canary_workspace_sheaf},
        {"cognitive.sheaf_efe_forager",  canary_sheaf_efe_forager},
        {"frontier.planner_nb_tropical", canary_frontier_planner_nb_tropical},
        {"frontier.tempering_sampler",   canary_frontier_tempering_sampler},
        {"bridge.procrustes_avx2",       canary_bridge_procrustes_avx2},
        {"bridge.gw_ot_align",           canary_bridge_gw_ot_align},
        {"bridge.writeback_firewall",    canary_bridge_writeback_firewall},
        {"bridge.tier_a_libllama",       canary_bridge_tier_a_libllama},
        {"bridge.metrology_judge",       canary_bridge_metrology_judge},
        {"cognitive.knowledge_mobilizer", canary_cognitive_knowledge_mobilizer},
        {"cognitive.dual_mode_chat",     canary_cognitive_dual_mode_chat},
        {"frontier.dm_vne",              canary_frontier_dm_vne},
        {"frontier.sb_qubo",             canary_frontier_sb_qubo},
        {"frontier.lorentz_index",       canary_frontier_lorentz_index},
        {"reason.causal_engine",         canary_reason_causal_engine},
        {"physics.syntergic_ghrr",       canary_physics_syntergic_ghrr},
        {"control.recursive_engine",     canary_control_recursive_engine},
        {"frontier.superposition",       canary_frontier_superposition},
        {"frontier.mi_coupling",         canary_frontier_mi_coupling},
        {"control.adaptive_intelligence_tuner",
                                          canary_control_adaptive_intelligence_tuner},
        {"control.quiet_hours_dev_mode", canary_control_quiet_hours_dev_mode},
        {"frontier.tensor_train_mps",    canary_frontier_tensor_train_mps},
        {"geometry.dimensionality",      canary_geometry_dimensionality},
    };
    int promoted = 0;
    for (const auto& entry : table) {
        if (entry.id == "bridge.tier_a_libllama") {
            if (!include_tier_a_libllama) continue;
            set_tier_a_probe_reason("NODATA:tier-a-probe-failed");
        }
        const std::string receipt = invoke_string(entry.fn);
        if (is_receipt(receipt)) {
            store_frontier_canary_receipt(entry.id, receipt);
            if (record_frontier_canary(entry.id, true, true)) ++promoted;
        }
    }
    return promoted;
}

/* -------------------------------------------------------------- default --- */

CapabilityRegistry build_default_registry() {
    CapabilityRegistry registry;

    constexpr const char* kNoTelemetry = "NODATA:no-telemetry";

    auto add = [&registry](std::string id, std::string entry_point,
                           std::string production_binary, std::string telemetry,
                           std::vector<std::string> test_ids, CapState state,
                           ProbeKind probe, std::string nodata_reason = {}) {
        Capability cap;
        cap.id                = std::move(id);
        cap.entry_point       = std::move(entry_point);
        cap.production_binary = std::move(production_binary);
        cap.telemetry         = std::move(telemetry);
        cap.test_ids          = std::move(test_ids);
        cap.state             = state;
        cap.probe             = probe;
        cap.nodata_reason     = std::move(nodata_reason);
        registry.add(std::move(cap));
    };

    /* --- subsystems proven by an in-process Behaviour probe ----------------- *
     * R34-03: a live binary name is not a call path. Each entry below runs the
     * real subsystem (construct + one real operation) inside the shipped
     * library during run_self_check; a probe that yields no observable result
     * stays NoData with a typed reason, never Reachable+Observed. */
    constexpr const char* kNotRun = "call-path-not-run-in-this-process";
    add("storage.wal", "cyberd", "cyberd", kNoTelemetry,
        {"test_storage_adapter"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    add("storage.pcsr", "cyberd", "cyberd", kNoTelemetry,
        {"test_storage_adapter"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    add("control.fsm", "cyberd", "cyberd", kNoTelemetry,
        {"test_control_sandbox"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    add("control.governor", "cyberd", "cyberd", kNoTelemetry,
        {"test_control_sandbox"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    add("control.leases", "cyberd", "cyberd", kNoTelemetry,
        {"test_runtime_daemon"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    add("metrology.tost", "cyber", "cyber", kNoTelemetry,
        {"test_fortress_metrology_fleet"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    /* detect_hardware() runs on this host through the self-check probe; the
     * state is still NoData until the probe actually returns evidence. */
    add("hardware.detect", "cyberd", "cyberd", kNoTelemetry,
        {"test_hardware"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    add("resources.governor", "cyberd", "cyberd", kNoTelemetry,
        {"test_resources"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    add("statistics.primitives", "cyber", "cyber", kNoTelemetry,
        {"test_statistics"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    add("control.conversation", "cyber", "cyber", kNoTelemetry,
        {"test_conversation"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    /* Self-model: `cyber self-model` and the daemon's first V1 step call
     * cyber::self::assemble(). The Behaviour probe assembles a model from
     * durable sources; nothing is promoted from the presence of the symbol. */
    add("self.model", "cyber", "cyber", kNoTelemetry,
        {"test_capability"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    /* RDF projection + SPARQL: the Behaviour probe builds a tiny KG, projects
     * it to N-Triples and JSON-LD, persists and re-reads both, and runs one
     * SPARQL query that must return the fixture edge. */
    add("kg.rdf_projection", "cyber", "cyber", kNoTelemetry,
        {"test_rdf", "test_sparql_equivalence", "test_capability"}, CapState::NoData,
        ProbeKind::Behaviour, "behaviour-probe-not-run-in-this-process");
    add("sandbox.landlock", "cyber", "cyber", kNoTelemetry,
        {"test_control_sandbox"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    add("fortress.engines", "cyber", "cyber", kNoTelemetry,
        {"test_fortress_metrology_fleet"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    add("cognitive.gnn", "cyber", "cyber", kNoTelemetry,
        {"test_kg_cognitive"}, CapState::NoData, ProbeKind::Behaviour,
        "behaviour-probe-not-run-in-this-process");
    /* 12-D substrate kernels: the Behaviour probe runs FWHT on this process and
     * checks its involution/AVX2 parity. No entry-point fallback. */
    add("cognitive.substrate12d", "cyber", "cyber", kNoTelemetry,
        {"test_substrate12d", "test_net_upgrade_spinout"}, CapState::NoData,
        ProbeKind::Behaviour, "behaviour-probe-not-run-in-this-process");

    /* --- newly landed subsystems: real Behaviour probes ------------------- *
     * Each probe constructs the subsystem and performs one real operation.
     * The entry stays NoData in the manifest until run_self_check executes
     * the probe; a probe that yields no observable result stays NoData with
     * a typed reason, never Reachable+Observed. */
    constexpr const char* kProbeNotRun = "behaviour-probe-not-run-in-this-process";
    add("memory.context_epoch", "cyber", "cyber", kNoTelemetry,
        {"test_context_epoch"}, CapState::NoData, ProbeKind::Behaviour, kProbeNotRun);
    add("cognitive.hnsw_index", "cyber", "cyber", kNoTelemetry,
        {"test_hnsw"}, CapState::NoData, ProbeKind::Behaviour, kProbeNotRun);
    add("metrology.bottleneck_diagnosis", "cyber", "cyber", kNoTelemetry,
        {"test_bottleneck"}, CapState::NoData, ProbeKind::Behaviour, kProbeNotRun);
    add("control.hypothesis_tournament", "cyber", "cyber", kNoTelemetry,
        {"test_tournament"}, CapState::NoData, ProbeKind::Behaviour, kProbeNotRun);
    add("control.taste_profile", "cyber", "cyber", kNoTelemetry,
        {"test_taste"}, CapState::NoData, ProbeKind::Behaviour, kProbeNotRun);
    add("kg.patch_engine", "cyber", "cyber", kNoTelemetry,
        {"test_capability"}, CapState::NoData, ProbeKind::Behaviour, kProbeNotRun);
    add("kg.agent_history_ingest", "cyber", "cyber", kNoTelemetry,
        {"test_agent_history", "test_capability"}, CapState::NoData, ProbeKind::Behaviour,
        kProbeNotRun);
    /* E19 workspace secret scan + indexer dispatch: real temp-ledger probes. */
    add("workspace.secret_scan", "cyber", "cyber", kNoTelemetry,
        {"test_workspace_secrets", "test_capability"}, CapState::NoData,
        ProbeKind::Behaviour, kProbeNotRun);
    add("workspace.index_dispatch", "cyber", "cyber", kNoTelemetry,
        {"test_workspace_secrets", "test_capability"}, CapState::NoData,
        ProbeKind::Behaviour, kProbeNotRun);
    /* Plan 13 REQ-A13-03/04: shipped self-check probes run the equal-byte SDM
     * and equal-KV-byte Hopfield matched-control harnesses. They prove the
     * harness call path and its NODATA/RED cut-wires; no advantage is claimed.
     * Both mechanisms are retired by that evidence (SDM ties within SESOI;
     * Hopfield is RED free-lunch), so the probes also prove the production
     * selector routes to the classical controls and turns a forced retired
     * mechanism into the matching CW_A13_ cut-wire. */
    add("cognitive.sdm_equal_byte_control", "cyber", "cyber", kNoTelemetry,
        {"test_plan13_sdm_hopfield_controls", "test_capability"},
        CapState::NoData, ProbeKind::Behaviour, kProbeNotRun);
    add("cognitive.hopfield_equal_kv_control", "cyber", "cyber", kNoTelemetry,
        {"test_plan13_sdm_hopfield_controls", "test_capability"},
        CapState::NoData, ProbeKind::Behaviour, kProbeNotRun);

    /* --- self-check itself: CallPath evidence set by run_self_check ------- *
     * The call path is admitted only with the receipt of the manifest it ran
     * over; a bare bool is reported as NODATA:runtime-evidence. */
    const bool self_check_ran = g_self_check_ran.load(std::memory_order_acquire);
    const std::string self_check_receipt = runtime_call_path_receipt("surface.self_check");
    const bool self_check_proved = self_check_ran && is_receipt(self_check_receipt);
    add("surface.self_check", "cyber", "cyber", kNoTelemetry,
        {"test_capability"},
        self_check_proved ? CapState::Exercised : CapState::NoData,
        ProbeKind::CallPath,
        self_check_proved ? std::string{}
                          : (self_check_ran
                                 ? std::string{"runtime-evidence-without-receipt"}
                                 : std::string{kNotRun}));

    /* --- advertised surface: proving a tool executes is Behaviour --------- *
     * A live binary name is not enough; the state stays NoData until the
     * stdio session is actually driven. */
    add("surface.mcp_server", "cyber-mcp", "cyber-mcp", kNoTelemetry,
        {"test_runtime_daemon"}, CapState::NoData, ProbeKind::Behaviour,
        "mcp-session-not-driven-in-this-process");

    /* Self-upgrade sovereignty: derived only from the process-local canary set
     * by `cyber upgrade <leg>` after a receipt was persisted. Never a symbol.
     * A leg that ran without a 64-hex receipt stays typed NoData. */
    const UpgradeRuntimeState upgrade_state = upgrade_runtime_state();
    const std::string upgrade_receipt = runtime_receipt_for("upgrade.self");
    if (upgrade_state == UpgradeRuntimeState::Absent) {
        add("upgrade.self", "cyber", "cyber", kNoTelemetry,
            {"test_runtime_daemon", "test_net_upgrade_spinout"}, CapState::NoData,
            ProbeKind::Canary, "canary-not-run-in-this-process");
    } else if (!is_receipt(upgrade_receipt)) {
        add("upgrade.self", "cyber", "cyber", kNoTelemetry,
            {"test_runtime_daemon", "test_net_upgrade_spinout"}, CapState::NoData,
            ProbeKind::Canary, "runtime-evidence-without-receipt");
    } else {
        add("upgrade.self", "cyber", "cyber", "cyber.upgrade_receipts_total",
            {"test_runtime_daemon", "test_net_upgrade_spinout"},
            upgrade_state == UpgradeRuntimeState::Observed ? CapState::Observed
                                                           : CapState::Exercised,
            ProbeKind::Canary);
    }

    /* Generative discovery loop: `cyber discover --generative` is the shipped
     * entry point. The state is derived from process-local runtime evidence,
     * never from the presence of the model-lab symbol; with no run it stays
     * honest NODATA, and a run without a 64-hex receipt stays NODATA too. */
    const GenerativeRuntimeState generative_state =
        generative_discovery_runtime_state();
    const std::string generative_receipt =
        runtime_receipt_for("cognitive.generative_discovery");
    if (generative_state == GenerativeRuntimeState::Absent) {
        add("cognitive.generative_discovery", "cyber", "cyber", kNoTelemetry,
            {"test_model_lab", "test_capability"}, CapState::NoData,
            ProbeKind::Canary, "canary-not-run-in-this-process");
    } else if (!is_receipt(generative_receipt)) {
        add("cognitive.generative_discovery", "cyber", "cyber", kNoTelemetry,
            {"test_model_lab", "test_capability"}, CapState::NoData,
            ProbeKind::Canary, "runtime-evidence-without-receipt");
    } else {
        add("cognitive.generative_discovery", "cyber", "cyber",
            generative_state == GenerativeRuntimeState::Observed
                ? "cyber.generative_discovery_rounds_total"
                : kNoTelemetry,
            {"test_model_lab", "test_capability"},
            generative_state == GenerativeRuntimeState::Observed
                ? CapState::Observed
                : CapState::Exercised,
            ProbeKind::Canary);
    }

    /* Clean-room transfer ledger: `cyber transfer-check` is the shipped entry
     * point. The state is derived from process-local runtime evidence, never
     * from the presence of the symbol; with no run it stays honest NODATA,
     * and a run without a 64-hex ledger receipt stays NODATA too. */
    const TransferRuntimeState transfer_state = transfer_runtime_state();
    const std::string transfer_receipt = runtime_receipt_for("kg.transfer_ledger");
    if (transfer_state == TransferRuntimeState::Absent) {
        add("kg.transfer_ledger", "cyber", "cyber", kNoTelemetry,
            {"test_transfer_ledger", "test_net_upgrade_spinout"}, CapState::NoData,
            ProbeKind::Canary, "canary-not-run-in-this-process");
    } else if (!is_receipt(transfer_receipt)) {
        add("kg.transfer_ledger", "cyber", "cyber", kNoTelemetry,
            {"test_transfer_ledger", "test_net_upgrade_spinout"}, CapState::NoData,
            ProbeKind::Canary, "runtime-evidence-without-receipt");
    } else {
        add("kg.transfer_ledger", "cyber", "cyber", "cyber.transfer_checks_total",
            {"test_transfer_ledger", "test_net_upgrade_spinout"},
            transfer_state == TransferRuntimeState::Observed ? CapState::Observed
                                                            : CapState::Exercised,
            ProbeKind::Canary);
    }

    /* SubQ provider: retired in favour of the declarative provider registry
     * (ADR-0025). Never silently dialed; stays honest typed NoData. */
    add("fleet.subq_provider", "cyber", "cyber",
        "NODATA:provider-retired:subq",
        {"test_subq_client"}, CapState::NoData, ProbeKind::CallPath,
        "provider-retired:subq");

    /* --- Plan 32-39 / Wave 4 capabilities (honest NoData until a live canary
     * receipt exists in this process; never claim S2+S3 from headers or unit tests). --- */
    constexpr const char* kCanaryNotRun = "canary-not-run-in-this-process";
    auto add_frontier_canary = [&](std::string id, std::vector<std::string> test_ids,
                                   const char* nodata_reason) {
        const FrontierCanaryState st = frontier_canary_state(id);
        const std::string receipt = runtime_canary_receipt(id);
        if (st == FrontierCanaryState::Absent) {
            add(std::move(id), "cyber", "cyber", kNoTelemetry, std::move(test_ids),
                CapState::NoData, ProbeKind::Canary, nodata_reason);
        } else if (!is_receipt(receipt)) {
            /* The canary state was recorded without a stored receipt: typed
             * absence, never an admissible claim. */
            add(std::move(id), "cyber", "cyber", kNoTelemetry, std::move(test_ids),
                CapState::NoData, ProbeKind::Canary, "runtime-evidence-without-receipt");
        } else {
            add(std::move(id), "cyber", "cyber",
                st == FrontierCanaryState::Observed ? "cyber.frontier_canary_passed"
                                                    : kNoTelemetry,
                std::move(test_ids),
                st == FrontierCanaryState::Observed ? CapState::Observed
                                                    : CapState::Exercised,
                ProbeKind::Canary);
        }
    };
    /* Plan 32-38 (10) */
    add_frontier_canary("belief.state", {"test_belief_state"}, kCanaryNotRun);
    add_frontier_canary("repair.clause_mask", {"test_clause_repair"}, kCanaryNotRun);
    add_frontier_canary("verify.energy_vector", {"test_energy_verifier"}, kCanaryNotRun);
    add_frontier_canary("control.bridge_elicitation", {"test_bridge_elicitation"}, kCanaryNotRun);
    add_frontier_canary("experiment.receipt_validator",
                        {"test_benchmark_inventor", "test_discovery", "test_frontier_arena", "test_tournament"},
                        kCanaryNotRun);
    add_frontier_canary("control.homeostatic_governor", {"test_pareto_governor"}, kCanaryNotRun);
    add_frontier_canary("kg.workspace_sheaf", {"test_cellular_sheaf"}, kCanaryNotRun);
    add_frontier_canary("cognitive.sheaf_efe_forager", {"test_sheaf_efe_forager"}, kCanaryNotRun);
    add_frontier_canary("frontier.planner_nb_tropical", {"test_frontier_planner"}, kCanaryNotRun);
    add_frontier_canary("frontier.tempering_sampler", {"test_frontier_tempering"}, kCanaryNotRun);
    /* Plan 39 / Wave 4 (10) */
    add_frontier_canary("bridge.procrustes_avx2", {"test_embedding_bridge"}, kCanaryNotRun);
    add_frontier_canary("bridge.gw_ot_align", {"test_embedding_bridge"}, kCanaryNotRun);
    add_frontier_canary("bridge.writeback_firewall", {"test_embedding_bridge"}, kCanaryNotRun);
    add_frontier_canary("bridge.tier_a_libllama", {"test_llama_bridge"},
                        tier_a_libllama_probe_nodata_reason());
    add_frontier_canary("bridge.metrology_judge", {"test_bridge_certify"}, kCanaryNotRun);
    add_frontier_canary("cognitive.knowledge_mobilizer", {"test_knowledge_mobilizer"}, kCanaryNotRun);
    add_frontier_canary("cognitive.dual_mode_chat", {"test_conversation"}, kCanaryNotRun);
    add_frontier_canary("frontier.dm_vne", {"test_frontier_dm_vne"}, kCanaryNotRun);
    add_frontier_canary("frontier.sb_qubo", {"test_frontier_sb_qubo"}, kCanaryNotRun);
    add_frontier_canary("frontier.lorentz_index", {"test_frontier_lorentz_index"}, kCanaryNotRun);
    /* Plan 40 / Wave 3 (3) */
    add_frontier_canary("reason.causal_engine", {"test_reasoning_engine"}, kCanaryNotRun);
    add_frontier_canary("physics.syntergic_ghrr", {"test_syntergic_field"}, kCanaryNotRun);
    add_frontier_canary("control.recursive_engine", {"test_recursive_engine"}, kCanaryNotRun);
    /* Plan 44 / Wave 12 frontier physics-grounded control (6) */
    add_frontier_canary("frontier.superposition", {"test_frontier_superposition"},
                        kCanaryNotRun);
    add_frontier_canary("frontier.mi_coupling", {"test_frontier_mi_coupling"},
                        kCanaryNotRun);
    add_frontier_canary("control.adaptive_intelligence_tuner",
                        {"test_adaptive_intelligence_tuner"}, kCanaryNotRun);
    add_frontier_canary("control.quiet_hours_dev_mode", {"test_hybrid_model_router"},
                        kCanaryNotRun);
    add_frontier_canary("frontier.tensor_train_mps",
                        {"test_frontier_mps_kv_seam"}, kCanaryNotRun);
    add("frontier.mps_kv_seam", "cyber", "cyber", kNoTelemetry,
        {"test_frontier_mps_kv_seam"}, CapState::NoData, ProbeKind::Canary,
        cyber::frontier::kMpsKvSeamGapStatus);
    /* Plan 47 / R58 dimensionality geometry */
    add_frontier_canary("geometry.dimensionality",
                        {"test_dimensionality_geometry", "test_capability"},
                        kCanaryNotRun);

    const PipelineRuntimeState pipeline_state = pipeline_runtime_state();
    const std::string pipeline_receipt =
        runtime_receipt_for("ctl.autonomous_pipeline.run_cycle");
    if (pipeline_state == PipelineRuntimeState::Absent) {
        add("ctl.autonomous_pipeline.run_cycle", "cyberd", "cyberd",
            "cyber.pipeline.cycles_total", {"test_autonomous_pipeline", "test_runtime_daemon"},
            CapState::NoData, ProbeKind::Canary, "canary-not-run-in-this-process");
    } else if (pipeline_state == PipelineRuntimeState::CallPathPresent) {
        add("ctl.autonomous_pipeline.run_cycle", "cyberd", "cyberd",
            "cyber.pipeline.cycles_total", {"test_autonomous_pipeline", "test_runtime_daemon"},
            CapState::Reachable, ProbeKind::Canary);
    } else if (!is_receipt(pipeline_receipt)) {
        /* The cycle ran but persisted no receivable receipt chain. */
        add("ctl.autonomous_pipeline.run_cycle", "cyberd", "cyberd",
            "cyber.pipeline.cycles_total", {"test_autonomous_pipeline", "test_runtime_daemon"},
            CapState::NoData, ProbeKind::Canary, "runtime-evidence-without-receipt");
    } else if (pipeline_state == PipelineRuntimeState::Exercised) {
        add("ctl.autonomous_pipeline.run_cycle", "cyberd", "cyberd",
            "cyber.pipeline.cycles_total", {"test_autonomous_pipeline", "test_runtime_daemon"},
            CapState::Exercised, ProbeKind::Canary);
    } else {
        add("ctl.autonomous_pipeline.run_cycle", "cyberd", "cyberd",
            "cyber.pipeline.cycles_total", {"test_autonomous_pipeline", "test_runtime_daemon"},
            CapState::Observed, ProbeKind::Canary);
    }

    return registry;
}

} // namespace cyber::capability
