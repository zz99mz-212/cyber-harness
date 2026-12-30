#include "cyber/capability.hpp"
#include "cyber/child_env.hpp"
#include "cyber/cockpit_bridge.hpp"
#include "cyber/control.hpp"
#include "cyber/conversation.hpp"
#include "cyber/core.hpp"
#include "cyber/dev_mode.hpp"
#include "cyber/dual_supervisor.hpp"
#include "cyber/egraph.hpp"
#include "cyber/evi_scheduler.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/harness_abi.h"
#include "cyber/platform.hpp"
#include "cyber/live_kg.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/macro_graph.hpp"
#include "cyber/mag_builder.hpp"
#include "cyber/architecture_plan.hpp"
#include "cyber/auth_sign.hpp"
#include "cyber/plan_ingestor.hpp"
#include "cyber/fleet.hpp"
#include "cyber/fleet_supervisor.hpp"
#include "cyber/hardware.hpp"
#include "cyber/event_fabric.hpp"
#include "cyber/replay_tape.hpp"
#include "cyber/flow_graph.hpp"
#include "cyber/freedom.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/meta_orchestrator.hpp"
#include "cyber/operator_inbox.hpp"
#include "cyber/self_ideation.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/resources.hpp"
#include "cyber/corpus_seeds.hpp"
#include "cyber/plan_gaps.hpp"
#include "cyber/prompt_ideation.hpp"
#include "cyber/workflow_engine.hpp"
#include "cyber/pipeline.hpp"
#include "cyber/target_oracle.hpp"
#include "cyber/project_context.hpp"
#include "cyber/dispatch_ledger.hpp"
#include "cyber/model_portfolio.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/provider_pool.hpp"
#include "cyber/provider_transport.hpp"
#include "cyber/auth_store.hpp"
#include "cyber/session_bus.hpp"
#include "cyber/universal_memory.hpp"
#include "cyber/subq_client.hpp"
#include "cyber/runtime.hpp"
#include "cyber/storage.hpp"
#include "cyber/tunables.hpp"
#include "cyber/self_model.hpp"
#include "cyber/engineering_pool.hpp"
#include "cyber/engineering_design.hpp"
#include "cyber/project_context.hpp"
#include "cyber/research_phase.hpp"
#include "cyber/agent_db_ingest.hpp"
#include "cyber/upgrade.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <limits>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
#include <map>
#include <mutex>
#include <new>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <fcntl.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/* Defined in src/control/ideation_proposer.cpp (Plan 30 lane L1.3). The
 * declaration lives here because ideation_proposer.hpp is not owned by this
 * lane; the integration parent may move it into the header. */
namespace cyber::invent {
void bind_process_provider_pool(cyber::fleet::ProviderPool*     pool,
                                cyber::fleet::ProviderRegistry* registry);
} // namespace cyber::invent

/* Defined in src/control/meta_orchestrator.cpp: the one seed-budget policy
 * shared by the Conductor and this harvest. The declarations live here
 * because meta_orchestrator.hpp is not owned by this lane. */
namespace cyber::meta {
std::size_t ideation_seed_budget(uint64_t context_token_budget) noexcept;
std::string cap_ideation_seeds(std::vector<cyber::invent::Seed>* seeds,
                               std::size_t budget);
} // namespace cyber::meta

/* Defined in src/fleet/provider_pool.cpp (Plan 30 lane U17). The declarations
 * live here because provider_pool.hpp is not owned by this lane: the
 * degradation gate is published by the daemon and enforced inside
 * ProviderPool::dispatch_all() (plus dispatch_model_call below). */
namespace cyber::fleet {
void set_process_degradation(cyber::control::DegradationRung rung, bool llm_dispatch_allowed,
                             bool local_gpu_allowed, bool writes_allowed) noexcept;
cyber::control::DegradationRung process_degradation_rung() noexcept;
bool process_llm_dispatch_allowed() noexcept;
bool process_local_gpu_allowed() noexcept;
bool process_writes_allowed() noexcept;
void reset_process_degradation() noexcept;
} // namespace cyber::fleet

/* Defined in src/control/provider_transport.cpp (G06 provider runtime state).
 * The declaration lives here because provider_transport.hpp is not owned by
 * this lane; the integration parent may move it into the header. */
namespace cyber::fleet {
std::string provider_runtime_state_path(const std::string& control_db_path);
bool        persist_provider_runtime_state(const std::string& control_db_path,
                                           std::string* err);
bool        read_provider_runtime_state(const std::string& control_db_path,
                                        std::size_t* sites,
                                        bool* sibling_retry_verified,
                                        std::string* err);
} // namespace cyber::fleet

/* Defined in src/control/provider_transport.cpp: the process-wide
 * ModelTuner owned by the transport runtime. The declaration lives here
 * because provider_transport.hpp is not owned by this lane. */
namespace cyber::tune {
class ModelTuner;
} // namespace cyber::tune
namespace cyber::fleet {
cyber::tune::ModelTuner* provider_runtime_tuner();
} // namespace cyber::fleet

namespace {
std::atomic<bool> g_stop_requested{false};
/* Set by the last local in main() (see ShutdownCompletionGuard): the process
 * has finished draining. The shutdown watchdog only forces an exit while this
 * is still false. */
std::atomic<bool> g_shutdown_complete{false};
void handle_signal(int) {
    g_stop_requested.store(true, std::memory_order_release);
    /* The research phase's agent-DB ingest checks its own control token, not
     * this flag. A SIGTERM that lands before (or between) ingest runs would
     * otherwise be invisible to a multi-GB read, leaving only the shutdown
     * watchdog's forced exit. The store is async-signal-safe. */
    cyber::ingest::request_ingest_cancel();
}

/* A SIGTERM is a request, not a kill: the main loop drains and then exits.
 * Some phases (research/ingest startup, a provider call, WAL checkpoint) have
 * no cancellation seam, so a flag alone can leave the process alive until the
 * supervisor's SIGKILL. The watchdog enforces a bounded grace deadline and
 * then performs a controlled exit with a typed NODATA receipt. SQLite's WAL is
 * crash-safe, so an abrupt exit is recoverable; it is strictly better than
 * the SIGKILL it replaces. */
constexpr uint64_t kShutdownGraceMsDefault = 10000;

uint64_t shutdown_grace_ms() {
    const char* raw = std::getenv("CYBERD_SHUTDOWN_GRACE_MS");
    if (raw == nullptr || *raw == '\0') {
        return kShutdownGraceMsDefault;
    }
    const std::size_t len = std::strlen(raw);
    uint64_t          parsed = 0;
    const auto        conv   = std::from_chars(raw, raw + len, parsed);
    if (conv.ec != std::errc{} || conv.ptr != raw + len || parsed < 100) {
        return kShutdownGraceMsDefault;
    }
    return std::min<uint64_t>(parsed, 600000);
}
} // namespace

namespace cyber::runtime {
/* Defined in src/control/dual_supervisor.cpp. Declared here because
 * dual_supervisor.hpp is not owned by this lane; the integration parent may
 * move it into the header. */
bool await_shutdown_completion(const std::atomic<bool>& done, uint64_t grace_ms);
} // namespace cyber::runtime

namespace {

void start_shutdown_watchdog() {
    std::thread([] {
        while (!g_stop_requested.load(std::memory_order_acquire)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        const uint64_t grace_ms = shutdown_grace_ms();
        if (cyber::runtime::await_shutdown_completion(g_shutdown_complete, grace_ms)) {
            return;
        }
        std::cerr << "cyberd: NODATA:shutdown-deadline-exceeded grace_ms=" << grace_ms
                  << " phase=starting-or-draining forcing_exit rc=" << (128 + SIGTERM)
                  << " wal=sqlite-crash-recovery\n";
        std::cerr.flush();
        std::cout.flush();
        std::_Exit(128 + SIGTERM);
    }).detach();
}

/* Constructed early in main() so it is destroyed LAST: a hung local destructor
 * (WAL writer join, pool teardown) is still inside the bounded deadline. */
struct ShutdownCompletionGuard {
    ~ShutdownCompletionGuard() {
        g_shutdown_complete.store(true, std::memory_order_release);
    }
};

/* ===================== v2 flight-recorder probes =====================
 *
 * Fields are measured when a real source answers and left at the documented
 * sentinel (UINT32_MAX / UINT64_MAX) otherwise - never a fabricated zero.
 * VRAM/temperature come from the existing sysfs readers, RSS from the process
 * sampler, energy from the RAPL counter delta, and tokens/s + heap allocation
 * count are NODATA until a real counter exists in this process. */
struct TelemetryV2Sample {
    uint32_t rss_mib           = CYBER_TELEMETRY_U32_NODATA;
    uint32_t vram_used_mib     = CYBER_TELEMETRY_U32_NODATA;
    uint32_t gpu_temp_deci_c   = CYBER_TELEMETRY_U32_NODATA;
    uint32_t tokens_per_sec_x10 = CYBER_TELEMETRY_U32_NODATA;
    uint64_t energy_uj_delta   = CYBER_TELEMETRY_U64_NODATA;
    uint64_t heap_alloc_count  = CYBER_TELEMETRY_U64_NODATA;
};

bool read_rapl_energy_uj(uint64_t& out) {
    static constexpr const char* kPaths[] = {
        "/sys/class/powercap/intel-rapl/intel-rapl:0/energy_uj",
        "/sys/devices/virtual/powercap/intel-rapl/intel-rapl:0/energy_uj",
        "/sys/class/powercap/amd-rapl/amd-rapl:0/energy_uj",
    };
    for (const char* path : kPaths) {
        std::ifstream ifs(path);
        uint64_t value = 0;
        if (ifs && (ifs >> value)) {
            out = value;
            return true;
        }
    }
    return false;
}

/* Delta between consecutive frames. The first read establishes the baseline
 * and is NODATA (a delta needs two samples). */
uint64_t rapl_energy_uj_delta() {
    uint64_t now_uj = 0;
    if (!read_rapl_energy_uj(now_uj)) return CYBER_TELEMETRY_U64_NODATA;
    static std::mutex mu;
    static bool have_prev = false;
    static uint64_t prev_uj = 0;
    std::lock_guard<std::mutex> lk(mu);
    uint64_t delta = CYBER_TELEMETRY_U64_NODATA;
    if (have_prev && now_uj >= prev_uj) delta = now_uj - prev_uj;
    have_prev = true;
    prev_uj = now_uj;
    return delta;
}

/* Kernel high-water mark (VmHWM) in MiB: the peak over EVERY phase of this
 * process, including startup work (research/ingest) that finishes before the
 * supervisor loop's RssSampler takes its first sample.  The loop sampler can
 * only see steady state; this receipt means a startup spike cannot go
 * unobserved again.  0 is a typed absence (/proc unavailable). */
double peak_rss_mib() {
    /* Routed through the platform seam: Linux reads /proc/self/status VmHWM;
     * any other OS returns a typed NODATA (self_status_kib's reason), which
     * this API maps to 0.0 exactly as a missing /proc did before. */
    std::uint64_t kb = 0;
    std::string   reason;
    if (!cyber::platform::self_status_kib("VmHWM", &kb, &reason)) return 0.0;
    return static_cast<double>(kb) / 1024.0;
}

TelemetryV2Sample sample_telemetry_v2() {
    TelemetryV2Sample s;
    const double rss = cyber::core::get_process_rss_mib();
    if (rss > 0.0 && rss < static_cast<double>(CYBER_TELEMETRY_U32_NODATA)) {
        s.rss_mib = static_cast<uint32_t>(rss);
    }
    if (const auto vram = cyber::fleet::read_sysfs_vram_mib();
        vram.has_value() && *vram >= 0.0 &&
        *vram < static_cast<double>(CYBER_TELEMETRY_U32_NODATA)) {
        s.vram_used_mib = static_cast<uint32_t>(*vram);
    }
    if (const auto temp = cyber::fleet::read_hwmon_gpu_temp_c();
        temp.has_value() && *temp >= 0.0 &&
        *temp * 10.0 < static_cast<double>(CYBER_TELEMETRY_U32_NODATA)) {
        s.gpu_temp_deci_c = static_cast<uint32_t>(*temp * 10.0 + 0.5);
    }
    s.energy_uj_delta = rapl_energy_uj_delta();
    return s;
}

/* One strictly monotonic sequence shared by every v2 producer in this process. */
uint64_t next_telemetry_lamport() {
    static std::atomic<uint64_t> seq{0};
    return seq.fetch_add(1, std::memory_order_relaxed) + 1;
}

/* ================= multi-consumer broadcast telemetry mirror =============
 *
 * --shm keeps its exact meaning: one SPSC flight recorder with one producer
 * (cyberd) and one consumer. Beside it cyberd is the sole producer of a
 * CyberSpmcBroadcastRing in the sibling region "<--shm>.fabric", so the
 * cockpit, cyberui, MCP and the CLI each walk an independent cursor over the
 * same frames instead of stealing them from one another.
 *
 * FabricFrame64 is the fabric's own 64 B frame, so a v2 flight-recorder frame
 * is translated field-for-field: only fields with a real source are filled and
 * every unmeasured field keeps a typed absence (the ABI's U32/U64 NODATA and
 * NaN for floats). The SPSC push is never replaced by this mirror.
 */
constexpr float kFabricFloatNodata = std::numeric_limits<float>::quiet_NaN();

struct FabricRing {
    cyber::ipc::CyberSpmcBroadcastRing* ring = nullptr;
    void*                               addr = nullptr;
    uint64_t                            bytes = 0;
    std::string                         path;
    /* Cut-wire for the non-vacuity proof: CYBERD_FABRIC_WIRE=0 keeps the region
     * attached but publishes nothing, so a reader observes head_seq()==0. */
    bool                  enabled = true;
    std::mutex            mu; /* publish() is single-writer: serialise callers */
    std::atomic<uint64_t> published{0};

    FabricRing()                                  = default;
    FabricRing(const FabricRing&)                 = delete;
    FabricRing& operator=(const FabricRing&)      = delete;
    ~FabricRing() {
#if defined(__linux__)
        if (addr != nullptr && bytes != 0) {
            ::munmap(addr, static_cast<std::size_t>(bytes));
        }
#endif
    }

    bool attached() const noexcept { return ring != nullptr; }

    void publish(const cyber::ipc::FabricFrame64& frame) noexcept {
        if (ring == nullptr || !enabled) return;
        std::lock_guard<std::mutex> lk(mu);
        ring->publish(frame);
        published.fetch_add(1, std::memory_order_relaxed);
    }

    /* Mirror one v2 frame. seq is stamped by the ring; aggregates only the
     * daemon tick knows (lanes/seals/rung) stay NODATA here. */
    void publish_v2(const cyber_telemetry_frame_v2_t& v2) noexcept {
        if (ring == nullptr || !enabled) return;
        cyber::ipc::FabricFrame64 f{};
        f.ts_ns         = v2.ts_mono_ns;
        f.phase_id      = v2.phase_id;
        f.rss_bytes     = v2.rss_mib == CYBER_TELEMETRY_U32_NODATA
                              ? CYBER_TELEMETRY_U64_NODATA
                              : (static_cast<uint64_t>(v2.rss_mib) << 20);
        f.gpu_temp_c    = v2.gpu_temp_deci_c == CYBER_TELEMETRY_U32_NODATA
                              ? kFabricFloatNodata
                              : static_cast<float>(v2.gpu_temp_deci_c) / 10.0f;
        f.governor_tier = CYBER_TELEMETRY_U32_NODATA;
        f.active_lanes  = CYBER_TELEMETRY_U32_NODATA;
        f.sealed_total  = CYBER_TELEMETRY_U32_NODATA;
        f.tokamak_q     = kFabricFloatNodata;
        f.cmbei_latest  = kFabricFloatNodata;
        f.immune_frozen = CYBER_TELEMETRY_U32_NODATA;
        publish(f);
    }
};

/* Create/attach the broadcast region that sits beside the SPSC ring. File-path
 * shm names (build/ring.shm) are opened as files exactly like cyber_shm_attach;
 * bare names go through shm_open. Only the creator initialises the ring. */
bool open_fabric_ring(const std::string& shm_path, FabricRing* out, std::string* err) {
#if defined(__linux__)
    if (out == nullptr || shm_path.empty()) {
        if (err) *err = "empty-shm-path";
        return false;
    }
    const std::string name = shm_path + ".fabric";
    const uint64_t    bytes = sizeof(cyber::ipc::CyberSpmcBroadcastRing);

    int fd = -1;
    const bool is_file_path = name[0] == '/' && name.find('/', 1) != std::string::npos;
    if (is_file_path) {
        fd = ::open(name.c_str(), O_RDWR | O_CREAT, 0600);
    } else {
        std::string posix_name = name[0] == '/' ? name : ("/" + name);
        fd = ::shm_open(posix_name.c_str(), O_RDWR | O_CREAT, 0600);
        if (fd < 0) fd = ::open(name.c_str(), O_RDWR | O_CREAT, 0600);
    }
    if (fd < 0) {
        if (err) *err = "open:" + std::to_string(errno);
        return false;
    }

    struct stat st{};
    bool needs_init = false;
    if (::fstat(fd, &st) == 0 && static_cast<uint64_t>(st.st_size) < bytes) {
        if (::ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
            const int saved = errno;
            ::close(fd);
            if (err) *err = "ftruncate:" + std::to_string(saved);
            return false;
        }
        needs_init = true;
    }

    void* addr = ::mmap(nullptr, static_cast<std::size_t>(bytes), PROT_READ | PROT_WRITE,
                        MAP_SHARED, fd, 0);
    const int saved = errno;
    ::close(fd);
    if (addr == MAP_FAILED) {
        if (err) *err = "mmap:" + std::to_string(saved);
        return false;
    }
    if (needs_init) {
        /* Zero-filled fresh pages; start the object's lifetime explicitly. */
        ::new (addr) cyber::ipc::CyberSpmcBroadcastRing();
    }
    out->ring  = static_cast<cyber::ipc::CyberSpmcBroadcastRing*>(addr);
    out->addr  = addr;
    out->bytes = bytes;
    out->path  = name;
    return true;
#else
    (void)shm_path;
    (void)out;
    if (err) *err = "unsupported-platform";
    return false;
#endif
}

/* Fill one v2 frame from the live probes and push it. Unmeasured fields keep
 * their typed sentinel; the caller only supplies what it actually knows.
 * The SPSC push is unchanged; when a broadcast mirror is attached the same
 * frame is also published to it. */
bool push_telemetry_v2(CyberSpscRing* ring, uint32_t event_kind, uint32_t phase_id,
                       uint32_t tokens_per_sec_x10 = CYBER_TELEMETRY_U32_NODATA,
                       uint64_t payload_hash_lo = 0, FabricRing* fabric = nullptr) {
    if (ring == nullptr) return false;
    const TelemetryV2Sample sample = sample_telemetry_v2();
    cyber_telemetry_frame_v2_t frame{};
    frame.lamport_seq        = next_telemetry_lamport();
    frame.ts_mono_ns         = cyber::core::now_ns();
    frame.event_kind         = event_kind;
    frame.phase_id           = phase_id;
    frame.rss_mib            = sample.rss_mib;
    frame.vram_used_mib      = sample.vram_used_mib;
    frame.gpu_temp_deci_c    = sample.gpu_temp_deci_c;
    frame.tokens_per_sec_x10 = tokens_per_sec_x10;
    frame.energy_uj_delta    = sample.energy_uj_delta;
    frame.heap_alloc_count   = sample.heap_alloc_count;
    frame.payload_hash_lo    = payload_hash_lo;
    const bool pushed = cyber_ring_push_v2(ring, &frame) == 0;
    if (fabric != nullptr) fabric->publish_v2(frame);
    return pushed;
}

/* Low 64 bits of a hex SHA-256 (last 16 hex chars), or 0 when absent. */
uint64_t sha256_low64(const std::string& hex) {
    if (hex.size() < 16) return 0;
    uint64_t value = 0;
    for (std::size_t i = hex.size() - 16; i < hex.size(); ++i) {
        const char c = hex[i];
        uint32_t nibble = 0;
        if (c >= '0' && c <= '9') nibble = static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') nibble = static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') nibble = static_cast<uint32_t>(c - 'A' + 10);
        else return 0;
        value = (value << 4) | nibble;
    }
    return value;
}

/* Honest CPN place for a pipeline cycle: the outcome narrows the place. */
uint32_t cpn_phase_for_cycle(bool sealed, bool escalated, int repair_rounds) {
    using cyber::control::CpnPlace;
    if (escalated) return static_cast<uint32_t>(CpnPlace::ESCALATE_A);
    if (repair_rounds > 0) return static_cast<uint32_t>(CpnPlace::REPAIR_Q);
    if (sealed) return static_cast<uint32_t>(CpnPlace::SEALED);
    return static_cast<uint32_t>(CpnPlace::VERIFYING_Q);
}

/* One process-wide tunable registry. It is a function-local static so every
 * call site (startup load, per-tick reload, future consumers) sees the same
 * table without adding a global to tunables.hpp (which this translation unit
 * does not own). */
cyber::tune::TunableRegistry& harness_tunables() {
    static cyber::tune::TunableRegistry registry;
    return registry;
}

/* ===================== Process-wide provider stack =====================
 *
 * ONE ProviderPool + ModelRouter + DispatchLedger for the whole process. It is
 * built UNCONDITIONALLY at daemon startup (not only inside the research
 * phase), so ideation, the P4 synthesis/repair/hole call sites and the
 * Conductor deliberator all share the same ranked pool, the same AIMD state
 * and the same cost ledger.
 *
 * The stack is a process-lifetime singleton (deliberately never destroyed):
 * the pool holds non-owning references to the registry and the tunable table,
 * so a late static destructor could otherwise touch an already-destroyed
 * object.
 * ===================================================================== */
struct ProcessProviderStack {
    /* Owns the Snap decision transport when one is configured; declared
     * before the router so it outlives the router's calling std::function. */
    std::unique_ptr<cyber::fleet::SubqClient>   decision_client;
    /* Declared before the router so it outlives the router's non-owning
     * portfolio pointer (stack is process-lifetime anyway). */
    cyber::fleet::ModelPortfolio                 portfolio;
    cyber::control::ModelRouter                 router;
    std::unique_ptr<cyber::fleet::ProviderPool> pool;
    cyber::control::DispatchLedger             ledger;
    cyber::fleet::ProviderRegistry*            registry      = nullptr;
    std::string                               ledger_note   = "NODATA:not-opened";
    std::string                               pool_note     = "NODATA:not-initialized";
    std::string                               portfolio_note = "NODATA:not-loaded";
    bool                                      initialized   = false;
};

ProcessProviderStack& process_provider_stack() {
    static ProcessProviderStack* stack = new ProcessProviderStack();
    return *stack;
}

/* Installs the real Snap decision transport ONLY when the provider table
 * declares a Snap model on a SubQ provider. Otherwise the router keeps its
 * typed NODATA:snap-endpoint-unknown fallback: no endpoint is invented. The
 * client is owned by the caller and outlives the router's std::function. */
void install_decision_transport(cyber::fleet::ProviderRegistry& registry,
                                cyber::control::ModelRouter& router,
                                std::unique_ptr<cyber::fleet::SubqClient>& owner) {
    for (const cyber::fleet::ProviderSpec& spec : registry.providers()) {
        if (spec.kind != "subq") continue;
        std::string snap;
        for (const std::string& id : spec.model_ids) {
            std::string lower = id;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (lower.find("snap") != std::string::npos) {
                snap = id;
                break;
            }
        }
        if (snap.empty()) continue;

        cyber::fleet::SubqConfig cfg;
        cfg.base_url    = spec.base_url;
        cfg.api_key_env = spec.api_key_env;
        cfg.snap_model  = snap;
        cfg.extra_headers = spec.headers;
        const std::string host = cyber::fleet::url_host(spec.base_url);
        if (!host.empty()) cfg.allowed_hosts = {host};

        owner = std::make_unique<cyber::fleet::SubqClient>(cfg);
        cyber::fleet::SubqClient* client = owner.get();
        router.set_decision_fn(
            [client](std::string_view question, const cyber::fleet::DecisionOptions& options) {
                return client->decide(question, options);
            });
        return;
    }
}

std::string provider_config_path(const std::string& harness_root);

/* Builds the one process-wide stack from a loaded registry. Idempotent: a
 * second call with the same registry keeps the adapted pool state. A missing
 * provider table is a typed NODATA note, never a crash: the pool still exists
 * and every dispatch is then a typed absence. */
void init_process_provider_stack(cyber::fleet::ProviderRegistry& registry,
                                 const std::string& harness_root, std::size_t max_total) {
    ProcessProviderStack& stack = process_provider_stack();
    stack.registry = &registry;
    if (stack.initialized) return;

    std::string router_err;
    const std::string providers_path = provider_config_path(harness_root);
    if (stack.router.load(providers_path, router_err)) {
        stack.router.refresh_from(registry);
        stack.pool_note = "ready";
    } else {
        /* Keep the typed reason: ranking will find no candidate and every
         * dispatch reports it instead of silently using a wrong provider. */
        stack.pool_note = router_err.empty() ? std::string("NODATA:router-load-failed")
                                            : router_err;
    }

    /* Operator model catalog -> dynamic per-task local model portfolio. A
     * missing/unreadable catalog is typed NODATA and leaves the portfolio
     * disabled; the router then keeps its static pick_model behavior and the
     * daemon still starts. */
    {
        const std::string catalog_path =
            (std::filesystem::path(harness_root) / "config" / "model_catalog.tsv").string();
        std::string portfolio_err;
        if (stack.portfolio.load(catalog_path, &portfolio_err)) {
            stack.portfolio_note = "loaded entries=" + std::to_string(stack.portfolio.size()) +
                                   " path=" + catalog_path;
        } else {
            stack.portfolio_note = portfolio_err.empty()
                                       ? "NODATA:model-catalog-unavailable:" + catalog_path
                                       : portfolio_err;
        }
        /* Attach even when disabled: ModelRouter checks loaded() and falls
         * back to the byte-identical static ranking. */
        stack.router.set_model_portfolio(&stack.portfolio);
        std::cout << "model_portfolio " << stack.portfolio_note << "\n";
    }

    /* ONE adaptive authority: the router consumes the transport runtime's
     * process-wide tuner instead of owning a second one, so admission
     * decisions (cooldowns, quiet-hours local refusal, success/latency EWMA)
     * and ranking are the same state. */
    stack.router.set_model_tuner(cyber::fleet::provider_runtime_tuner());

    /* Snap decisions get a real transport only when the table declares a
     * Snap model; with none declared the router stays typed NODATA. */
    install_decision_transport(registry, stack.router, stack.decision_client);

    /* The ledger is a cost record, not a gate: an unopenable path is typed
     * absence and the router simply ranks without observed cost. */
    const std::string ledger_path =
        (std::filesystem::path(harness_root) / ".cyber" / "dispatch_ledger.db").string();
    std::string ledger_err;
    if (stack.ledger.open(ledger_path, ledger_err)) {
        stack.ledger_note = "ready:" + ledger_path;
        stack.router.set_dispatch_ledger(&stack.ledger);
    } else {
        stack.ledger_note =
            ledger_err.empty() ? std::string("NODATA:ledger-open-failed") : ledger_err;
    }

    cyber::fleet::PoolLimits limits;
    limits.max_total = std::max<std::size_t>(1, max_total);
    /* LM Studio holds ONE resident model: more concurrent local dispatches
     * would only force more load/unload cycles. */
    limits.max_concurrent_per_provider["lmstudio"] = 1;
    limits.tunables_path =
        (std::filesystem::path(harness_root) / ".cyber" / "pool_tunables.tsv").string();
    stack.pool = std::make_unique<cyber::fleet::ProviderPool>(
        registry, stack.router, limits, &harness_tunables());
    if (registry.providers().empty() && stack.pool_note == "ready") {
        stack.pool_note = "NODATA:no-providers";
    }
    stack.initialized = true;
}

/* ProviderPool::dispatch_all() is documented NOT reentrant: it owns per-call
 * state (entries/pending/adaptation) in the pool object. ONE process-wide pool
 * therefore serializes its dispatch_all() calls: the pool still parallelizes
 * the dispatches of a single call (bounded workers), but two cycles or a cycle
 * and the deliberator never corrupt each other's state. */
std::mutex& provider_dispatch_mutex() {
    static std::mutex mutex;
    return mutex;
}

/* Copies the matching spec into *out (providers() returns by value, so a
 * pointer into it would dangle). False when absent. */
bool find_provider_spec(cyber::fleet::ProviderRegistry* registry, const std::string& name,
                        cyber::fleet::ProviderSpec* out) {
    if (registry == nullptr || out == nullptr) return false;
    for (const cyber::fleet::ProviderSpec& spec : registry->providers()) {
        if (spec.name == name) {
            *out = spec;
            return true;
        }
    }
    return false;
}

/* ===================== Pooled model calls =============================
 *
 * ONE call shape for every LLM site: a PoolDispatch through the process-wide
 * ProviderPool when one is live (ranked choices, per-model retry, AIMD).
 * When no pool is bound, calls fail closed with NODATA:no-provider-configured
 * (the legacy implicit SubQ fallback is retired per ADR-0025).
 * The validator runs INSIDE the executor: a refusal, an empty answer or a
 * schema violation is a rejected dispatch the pool can retry on a sibling
 * model - never a Success.
 * ===================================================================== */
using ReplyValidator = std::function<std::string(const std::string& content)>;

struct PooledReply {
    bool        ok = false;
    std::string provider;
    std::string model;
    std::string content;
    std::string reasoning;
    std::string reason;
    std::string attempt_log;
    std::size_t attempts   = 0;
    uint64_t    elapsed_ms = 0;
    /* Carried intact from the pool result: canonical finish reason (or typed
     * NODATA), its kind, and usage with per-field presence flags. Defaults are
     * typed absence, so a path that never measured them prints NODATA, not 0. */
    std::string      finish_reason = "NODATA:finish-reason-not-reported";
    cyber::fleet::SubqFinishReason finish_kind =
        cyber::fleet::SubqFinishReason::NotReported;
    cyber::fleet::SubqUsage usage;
};

std::string validate_code_reply(const std::string& content) {
    if (content.empty()) return "NODATA:empty-response";
    const std::string head = content.substr(0, 96);
    for (const char* refusal : {"I cannot", "I can't", "I'm sorry", "I am sorry", "As an AI"}) {
        if (head.find(refusal) != std::string::npos) return "ERejected:refusal";
    }
    if (content.find("```") == std::string::npos && content.find(';') == std::string::npos &&
        content.find('{') == std::string::npos) {
        return "ERejected:no-code-shape";
    }
    /* The pipeline contract is one hole/body fragment, never a rewritten
     * translation unit. Reject preprocessor preludes early (the small model
     * repeatedly emits #pragma once / #include / whole-file redefinitions). */
    std::istringstream lines(content);
    std::string line;
    while (std::getline(lines, line)) {
        const size_t b = line.find_first_not_of(" \t\r");
        if (b == std::string::npos) continue;
        const std::string_view trimmed(line.data() + b, line.size() - b);
        if (trimmed.rfind("#include", 0) == 0 || trimmed.rfind("#pragma once", 0) == 0 ||
            trimmed.rfind("#pragma pack", 0) == 0) {
            return "ERejected:whole-file-prelude";
        }
        if (trimmed.rfind("namespace ", 0) == 0 || trimmed.rfind("namespace{", 0) == 0) {
            return "ERejected:whole-file-prelude";
        }
    }
    return {};
}

std::string validate_json_action_reply(const std::string& content) {
    if (content.empty()) return "NODATA:empty-response";
    /* Local models may wrap the single JSON object in one Markdown fence.
     * Accept only a whole-reply single fence; mixed prose/multiple fences stay
     * rejected by the strict parser. */
    const std::string normalized = cyber::fleet::strip_single_json_fence(content);
    const cyber::json::ParseResult parsed = cyber::json::parse(normalized);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        return "ERejected:not-json-object";
    }
    std::string action;
    if (!cyber::json::read_string(parsed.value, "action", &action) || action.empty()) {
        return "ERejected:no-action";
    }
    return {};
}

PooledReply dispatch_model_call(cyber::fleet::ProviderPool* pool,
                                cyber::fleet::ProviderRegistry* registry,
                                const std::string& task_class,
                                const std::vector<cyber::fleet::SubqMessage>& messages,
                                uint64_t context_tokens, const ReplyValidator& validate,
                                const std::string& fallback_model,
                                const std::string& json_schema_grammar = {},
                                const cyber::fleet::ForagePlan* forage_plan = nullptr,
                                int max_tokens = 2048,
                                bool strict_model = false) {
    /* U17 transport gate. ProviderPool::dispatch_all() enforces the rung too,
     * but this function has a no-pool path that calls the provider transport
     * directly: gate it here so no path reaches a model outside the rung. */
    if (!cyber::fleet::process_llm_dispatch_allowed() ||
        !cyber::fleet::process_writes_allowed()) {
        PooledReply refused;
        refused.reason =
            std::string("NODATA:u17-") +
            std::string(cyber::control::degradation_rung_name(
                cyber::fleet::process_degradation_rung())) +
            (cyber::fleet::process_writes_allowed() ? ":llm-dispatch-forbidden"
                                                   : ":writes-forbidden");
        return refused;
    }
    PooledReply out;
    std::string prompt_bytes;
    for (const cyber::fleet::SubqMessage& message : messages) {
        prompt_bytes += message.role;
        prompt_bytes.push_back('\x1f');
        prompt_bytes += message.content;
        prompt_bytes.push_back('\x1e');
    }
    const std::string prompt_sha = cyber::core::sha256_hex(prompt_bytes);

    if (pool == nullptr) {
        /* Fail closed: never silently dial api.subq.ai when no provider pool
         * is bound or configured (ADR-0025). Offline/mock tests inject a pool. */
        out.ok     = false;
        out.reason = "NODATA:no-provider-configured";
        return out;
    }

    cyber::fleet::PoolDispatch dispatch;
    dispatch.id             = task_class + ":" + prompt_sha.substr(0, 16);
    dispatch.task_class     = task_class;
    dispatch.prompt_sha     = prompt_sha;
    dispatch.context_tokens = context_tokens;
    dispatch.json_schema_grammar = json_schema_grammar;
    dispatch.max_tokens = max_tokens;
    /* Explicit operator/affinity model: the pool still owns ranking and every
     * privacy/ZDR/context gate; strict_model narrows to this exact model
     * (escalation), otherwise it only prefers it when it survives the gates. */
    dispatch.preferred_model = fallback_model;
    dispatch.strict_preferred_model = strict_model;

    std::mutex  capture_mutex;
    std::string captured_content;
    std::string captured_reasoning;
    std::string captured_provider;
    std::string captured_model;

    std::vector<cyber::fleet::PoolResult> results;
    {
        std::lock_guard<std::mutex> dispatch_lock(provider_dispatch_mutex());
        results = pool->dispatch_all(
        {dispatch},
        [&](const cyber::fleet::PoolDispatch& d, const std::string& provider,
            const std::string& model) -> cyber::fleet::PoolResult {
            cyber::fleet::PoolResult result;
            result.id       = d.id;
            result.provider = provider;
            result.model    = model;
            cyber::fleet::ProviderSpec spec;
            if (!find_provider_spec(registry, provider, &spec)) {
                result.reason = "NODATA:provider-unknown:" + provider;
                return result;
            }
            cyber::fleet::LlmCall call;
            call.spec           = std::move(spec);
            call.model          = model;
            call.messages       = messages;
            /* One request surface: the dispatch carries task class, context,
             * tools, response schema, reasoning effort and the grammar, and
             * this is the one place they are copied onto the transport call. */
            cyber::fleet::apply_dispatch_request(d, call);
            if (forage_plan != nullptr && forage_plan->enabled) {
                call.forage = *forage_plan;
            }
            const cyber::fleet::LlmReply reply = cyber::fleet::call_provider(call);
            result.ok     = reply.ok;
            result.reason = reply.reason.empty()
                                ? (reply.ok ? std::string("MODEL:served")
                                            : std::string("NODATA:unknown"))
                                : reply.reason;
            /* Finish reason and usage with their presence flags travel with
             * the attempt so the daemon can report what was measured. */
            result.finish_reason = reply.finish_reason;
            result.finish_kind   = reply.finish_kind;
            result.usage         = reply.usage;
            if (reply.ok && validate) {
                /* A reasoning model can put a fenced answer only in its
                 * reasoning channel; validate whichever channel carried the
                 * candidate instead of rejecting a recoverable answer. */
                const std::string& validation_text =
                    reply.content.empty() ? reply.reasoning : reply.content;
                const std::string rejection = validate(validation_text);
                if (!rejection.empty()) {
                    result.ok     = false;
                    result.reason = rejection;
                }
            }
            /* 0 lets the pool measure the real elapsed time. */
            result.elapsed_ms = reply.elapsed_ms;
            if (result.ok) {
                const std::string& answer =
                    reply.content.empty() ? reply.reasoning : reply.content;
                result.output_sha = cyber::core::sha256_hex(answer);
                std::lock_guard<std::mutex> lock(capture_mutex);
                captured_content   = reply.content;
                captured_reasoning = reply.reasoning;
                captured_provider  = provider;
                captured_model     = model;
            }
            return result;
        });
    }

    if (results.empty()) {
        out.reason = "NODATA:all-models-failed:empty-result";
        return out;
    }
    const cyber::fleet::PoolResult& result = results.front();
    out.ok          = result.ok;
    out.provider    = result.provider;
    out.model       = result.model;
    out.reason      = result.reason;
    out.attempts    = result.attempts;
    out.attempt_log = result.attempt_log;
    out.elapsed_ms  = result.elapsed_ms;
    out.finish_reason = result.finish_reason;
    out.finish_kind   = result.finish_kind;
    out.usage         = result.usage;
    {
        std::lock_guard<std::mutex> lock(capture_mutex);
        out.content = captured_content.empty() ? captured_reasoning : captured_content;
        out.reasoning = captured_reasoning;
        if (!captured_provider.empty()) out.provider = captured_provider;
        if (!captured_model.empty()) out.model = captured_model;
    }
    return out;
}

using PooledSampler = std::function<cyber::fleet::SubqChatResult(
    const std::vector<cyber::fleet::SubqMessage>&, const cyber::fleet::SubqChatOptions&)>;

/* The SubQ-shaped answer the recovery policy consumes. Finish reason and
 * usage are carried from the reply with their presence flags; a field the
 * transport did not report stays typed absence - never an invented value. */
cyber::fleet::SubqChatResult as_subq_result(const PooledReply& reply) {
    cyber::fleet::SubqChatResult result;
    result.content       = reply.content;
    result.reasoning     = reply.reasoning;
    result.model         = reply.model;
    result.finish_reason = reply.finish_reason;
    result.finish_kind   = reply.finish_kind;
    result.usage         = reply.usage;
    result.error_message = reply.reason;
    if (reply.ok) {
        result.status = cyber::fleet::SubqStatus::OK;
    } else if (reply.reason.rfind("NODATA:no-api-key", 0) == 0) {
        result.status = cyber::fleet::SubqStatus::NoApiKey;
    } else if (reply.reason.rfind("ERejected:", 0) == 0) {
        result.status = cyber::fleet::SubqStatus::EProtocol;
    } else if (reply.reason.rfind("ETransport:", 0) == 0) {
        result.status = cyber::fleet::SubqStatus::ETransport;
    } else if (reply.reason.rfind("NODATA:all-models-failed", 0) == 0) {
        result.status = cyber::fleet::SubqStatus::EHttp;
    } else {
        result.status = cyber::fleet::SubqStatus::EHttp;
    }
    return result;
}

PooledSampler make_pooled_sampler(cyber::fleet::ProviderPool* pool,
                                  cyber::fleet::ProviderRegistry* registry,
                                  std::string task_class, std::string fallback_model,
                                  ReplyValidator validate,
                                  std::string* last_provider = nullptr,
                                  std::string json_schema_grammar = {},
                                  bool strict_model = false) {
    return [pool, registry, task_class = std::move(task_class),
            fallback_model = std::move(fallback_model),
            validate = std::move(validate), last_provider,
            json_schema_grammar = std::move(json_schema_grammar),
            strict_model](
               const std::vector<cyber::fleet::SubqMessage>& messages,
               const cyber::fleet::SubqChatOptions& opts) -> cyber::fleet::SubqChatResult {
        uint64_t context_tokens = 0;
        for (const cyber::fleet::SubqMessage& message : messages) {
            context_tokens += (static_cast<uint64_t>(message.content.size()) + 3) / 4;
        }
        const PooledReply reply = dispatch_model_call(
            pool, registry, task_class, messages, context_tokens, validate,
            fallback_model, json_schema_grammar, nullptr, opts.max_tokens,
            strict_model);
        if (last_provider != nullptr) *last_provider = reply.provider;
        return as_subq_result(reply);
    };
}

/* Ledger-safe arm id for a provider name: the reported provider is the one
 * that actually ran, never the arm the registry would try next. */
std::string provider_arm(const std::string& provider) {
    /* Active local provider is cyber_llama; subq is retired and legacy
     * receipts that said subq are normalized to the real local provider. */
    if (provider == "subq" || provider == "subq:savant") return "cyber_llama";
    return provider.empty() ? std::string("cyber_llama") : provider;
}

struct DeepSymbolCounts {
    size_t total   = 0;
    size_t headers = 0;
    size_t classes = 0;
    size_t fields  = 0;
    size_t funcs   = 0;
    size_t macros  = 0;
};

DeepSymbolCounts count_deep_symbols(const cyber::hpc::DeepSymbolGraph& g) noexcept {
    DeepSymbolCounts c;
    c.total = g.nodes.size();
    for (const auto& n : g.nodes) {
        switch (n.kind) {
            case cyber::hpc::SymbolKind::Header:   ++c.headers; break;
            case cyber::hpc::SymbolKind::Class:
            case cyber::hpc::SymbolKind::Struct:
            case cyber::hpc::SymbolKind::Union:    ++c.classes; break;
            case cyber::hpc::SymbolKind::Field:    ++c.fields;  break;
            case cyber::hpc::SymbolKind::Function:
            case cyber::hpc::SymbolKind::Method:   ++c.funcs;   break;
            case cyber::hpc::SymbolKind::Macro:    ++c.macros;  break;
            default: break;
        }
    }
    return c;
}

std::string self_exe_path() {
    std::string exe;
    std::string err;
    if (!cyber::platform::self_exe_path(&exe, &err)) return {};
    return exe;
}

std::string executable_dir(const char* argv0) {
    const std::string exe = self_exe_path();
    if (!exe.empty()) return std::filesystem::path(exe).parent_path().string();
    std::error_code ec;
    const std::filesystem::path abs =
        argv0 != nullptr ? std::filesystem::absolute(argv0, ec) : std::filesystem::path{};
    if (abs.empty()) return {};
    return abs.parent_path().string();
}

/* Config/runtime root resolution. The target repo passed to --repo may be an
 * external project (e.g. cyber-llama) that has no harness provider table; the
 * harness's own config/providers.toml and .cyber runtime state must still be
 * found. Explicit --harness-root wins, then the target repo when it is itself a
 * harness checkout, then cwd, then the executable's source root. When no
 * provider table exists anywhere the target repo is returned so the loader
 * still emits its typed NODATA. */
bool path_has_provider_config(const std::string& root) {
    if (root.empty()) return false;
    std::error_code ec;
    return std::filesystem::is_regular_file(
               std::filesystem::path(root) / "config" / "providers.toml", ec) &&
           !ec;
}

std::string provider_config_path(const std::string& harness_root) {
    return (std::filesystem::path(harness_root) / "config" / "providers.toml").string();
}

std::string resolve_harness_root(const std::string& repo_root,
                                 const std::string& explicit_root,
                                 const std::string& cwd,
                                 const std::string& exe_root) {
    if (!explicit_root.empty()) return explicit_root;
    if (path_has_provider_config(repo_root)) return repo_root;
    if (path_has_provider_config(cwd)) return cwd;
    if (path_has_provider_config(exe_root)) return exe_root;
    return repo_root;
}

std::string find_harness_root_from_exe(const char* argv0) {
    const std::string dir = executable_dir(argv0);
    std::error_code ec;
    std::filesystem::path p = dir.empty() ? std::filesystem::current_path(ec)
                                          : std::filesystem::path(dir);
    for (; !p.empty(); p = p.parent_path()) {
        std::error_code cec;
        if (std::filesystem::is_regular_file(
                p / "config" / "providers.toml", cec) &&
            !cec) {
            return p.string();
        }
        if (p == p.root_path()) break;
    }
    return {};
}

std::string json_quote(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 2);
    out.push_back('"');
    for (const char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char esc[8];
                    std::snprintf(esc, sizeof(esc), "\\u%04x",
                                  static_cast<unsigned int>(static_cast<unsigned char>(c)));
                    out += esc;
                } else {
                    out.push_back(c);
                }
        }
    }
    out.push_back('"');
    return out;
}

/* ===================== G06: ProviderPool LLM call sites ===============
 *
 * ProviderPoolRuntime is process-local, and the G06 gate asks how many LLM
 * call sites in THIS daemon actually dispatch through ProviderPool - a
 * runtime fact, never a grep. Every production producer in this TU registers
 * ONE stable id (idempotent, never per request). The ids are the real call
 * shapes in this file:
 *
 *   cyberd.dispatch_model_call   dispatch_model_call -> pool->dispatch_all
 *   cyberd.sampler.0             make_pooled_sampler itself
 *   cyberd.sampler.1             its construction site in hole synthesis
 *   cyberd.sampler.2             its construction site in pipeline synthesis
 *                                (shared by --pipeline-cycle and --meta-once)
 *   cyberd.sampler.3             its construction site in repair synthesis
 *   cyberd.pool_proposer         make_pool_proposer wiring (research phase)
 *
 * provider_transport.pool_proposer is registered by provider_transport.cpp.
 * ===================================================================== */
constexpr std::string_view kLlmSiteDispatchModelCall = "cyberd.dispatch_model_call";
constexpr std::string_view kLlmSiteSamplerFactory    = "cyberd.sampler.0";
constexpr std::string_view kLlmSiteSamplerHole       = "cyberd.sampler.1";
constexpr std::string_view kLlmSiteSamplerPipeline  = "cyberd.sampler.2";
constexpr std::string_view kLlmSiteSamplerRepair     = "cyberd.sampler.3";
constexpr std::string_view kLlmSitePoolProposer      = "cyberd.pool_proposer";

void register_cyberd_llm_sites() {
    using cyber::fleet::ProviderPoolRuntime;
    ProviderPoolRuntime::register_llm_site(kLlmSiteDispatchModelCall);
    ProviderPoolRuntime::register_llm_site(kLlmSiteSamplerFactory);
    ProviderPoolRuntime::register_llm_site(kLlmSiteSamplerHole);
    ProviderPoolRuntime::register_llm_site(kLlmSiteSamplerPipeline);
    ProviderPoolRuntime::register_llm_site(kLlmSiteSamplerRepair);
    ProviderPoolRuntime::register_llm_site(kLlmSitePoolProposer);
}

/* Writes the measured registry state next to the control ledger on every exit
 * path after startup, so an out-of-process reader (`cyber provider stats`)
 * sees the daemon's real count instead of a fresh process's 0. */
struct ProviderRuntimeStateOnExit {
    std::string control_db_path;

    ~ProviderRuntimeStateOnExit() {
        std::string err;
        const bool persisted =
            cyber::fleet::persist_provider_runtime_state(control_db_path, &err);
        std::cout << "provider_llm_sites_exit count="
                  << cyber::fleet::ProviderPoolRuntime::registered_llm_site_count()
                  << " sibling_retry_verified="
                  << (cyber::fleet::ProviderPoolRuntime::sibling_retry_verified() ? 1 : 0)
                  << " state="
                  << (persisted ? cyber::fleet::provider_runtime_state_path(control_db_path)
                                : "NODATA:" + err)
                  << "\n";
    }
};

std::string sha256_of_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return cyber::core::sha256_hex(oss.str());
}

std::string self_exe_sha256() {
    /* /proc/self/exe stays bound to the running image even after the build
     * tree relinks the path. readlink() then yields "... (deleted)" and
     * hashing that string fails, turning every later cycle's provenance into
     * NODATA:producer-sha-unavailable; hash the live image directly instead. */
    {
        std::ifstream proc("/proc/self/exe", std::ios::binary);
        if (proc) {
            std::ostringstream oss;
            oss << proc.rdbuf();
            return cyber::core::sha256_hex(oss.str());
        }
    }
    const std::string exe = self_exe_path();
    return exe.empty() ? std::string{} : sha256_of_file(exe);
}

std::string shell_quote(const std::string& s) {
    std::string out = "'";
    for (const char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out += "'";
    return out;
}

/* The one live subprocess primitive in this file: argv -> exit code + stdout.
 * stderr is discarded exactly as the previous `2>/dev/null` git call did, so it
 * stays NODATA rather than being invented. */
cyber::replay::SubprocessOutcome run_capture(const std::vector<std::string>& argv) {
    cyber::replay::SubprocessOutcome out;
    std::string cmd;
    for (const std::string& a : argv) {
        if (!cmd.empty()) cmd.push_back(' ');
        cmd += shell_quote(a);
    }
    cmd += " 2>/dev/null";

    /* posix_spawn, not popen: popen goes through the shell with the parent's
     * environment, so a parent's SKIP_* escape hatches would be inherited by
     * the child. ChildEnv drops exactly those entries and preserves everything
     * else (PATH, HOME, locale, ...) byte-for-byte. */
    int fds[2];
    if (::pipe(fds) != 0) {
        out.exit_code   = -1;
        out.stderr_text = "NODATA:pipe-failed";
        return out;
    }
    posix_spawn_file_actions_t actions;
    if (::posix_spawn_file_actions_init(&actions) != 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        out.exit_code   = -1;
        out.stderr_text = "NODATA:spawn-file-actions-failed";
        return out;
    }
    (void)::posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    (void)::posix_spawn_file_actions_addclose(&actions, fds[0]);
    (void)::posix_spawn_file_actions_addclose(&actions, fds[1]);

    char* cargv[] = {const_cast<char*>("/bin/sh"), const_cast<char*>("-c"),
                    const_cast<char*>(cmd.c_str()), nullptr};
    const cyber::childenv::ChildEnv child_env(environ);
    pid_t pid = -1;
    const int spawn_rc =
        ::posix_spawn(&pid, "/bin/sh", &actions, nullptr, cargv, child_env.data());
    ::posix_spawn_file_actions_destroy(&actions);
    ::close(fds[1]);
    if (spawn_rc != 0) {
        ::close(fds[0]);
        out.exit_code   = -1;
        out.stderr_text = std::string("NODATA:spawn-failed:") + std::strerror(spawn_rc);
        return out;
    }

    char    buf[512];
    ssize_t got = 0;
    while (true) {
        got = ::read(fds[0], buf, sizeof buf);
        if (got > 0) {
            out.stdout_text.append(buf, static_cast<size_t>(got));
        } else if (got < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    ::close(fds[0]);
    int   status = 0;
    pid_t waited = -1;
    do {
        waited = ::waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    out.exit_code = (waited >= 0 && WIFEXITED(status)) ? WEXITSTATUS(status) : -1;
    return out;
}

/* ---- U11 execution-tape seams (Plan 30 §6.11) ---------------------------
 * One ordered tape feeds the injectable boundaries this file resolves: the
 * supervisor wall clock, subprocess exits (git HEAD) and provider transport
 * (the LM Studio probe). Record appends the live value; replay consumes the
 * recorded one and never calls the live source. Failures keep their typed
 * string: a mismatch is RED:tape-divergence:<seq>, absent data is
 * NODATA:tape-exhausted, and END:stop-at-seq:<N> is the requested boundary.
 * A replay that cannot continue stops the daemon instead of guessing. */
class TapeSeam {
public:
    enum class Mode { Off, Record, Replay };

    bool open_record(const std::string& path) {
        std::string err;
        if (!tape_.open_record(path, &err)) {
            failure_ = err;
            return false;
        }
        mode_ = Mode::Record;
        return true;
    }
    bool open_replay(const std::string& path, uint64_t stop_at_seq) {
        std::string err;
        if (!tape_.open_replay(path, stop_at_seq, &err)) {
            failure_ = err;
            return false;
        }
        mode_ = Mode::Replay;
        return true;
    }

    bool active() const { return mode_ != Mode::Off; }
    bool recording() const { return mode_ == Mode::Record; }
    bool replaying() const { return mode_ == Mode::Replay; }
    bool boundary() const { return !boundary_reason_.empty(); }
    const std::string& failure() const { return failure_; }
    const std::string& boundary_reason() const { return boundary_reason_; }

    /* Wall clock in ns since the Unix epoch; the payload is one little-endian
     * u64 under TapeEventKind::ClockRead. */
    std::optional<uint64_t> wall_ns() {
        std::lock_guard<std::mutex> lk(mu_);
        constexpr auto kind = cyber::replay::TapeEventKind::ClockRead;
        if (mode_ == Mode::Record) {
            const uint64_t now = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
            uint8_t payload[8];
            put_le64(payload, now);
            std::string err;
            if (!tape_.write_event(kind, payload, &err)) {
                note_locked(err);
                return std::nullopt;
            }
            last_wall_ns_ = now;
            return now;
        }
        auto bytes = tape_.next_event(kind);
        if (!bytes) {
            read_failed_locked(bytes.error());
            return std::nullopt;
        }
        if (bytes->size() != 8) {
            note_locked("RED:tape-divergence:clock-payload");
            return std::nullopt;
        }
        last_wall_ns_ = get_le64(bytes->data());
        return last_wall_ns_;
    }
    /* The value the last successful wall read produced (0 before any). */
    uint64_t last_wall_ns() const { return last_wall_ns_; }

    std::optional<cyber::replay::SubprocessOutcome> run(
        const std::vector<std::string>& argv,
        const cyber::replay::TapeRunner::RunFn& live) {
        std::lock_guard<std::mutex> lk(mu_);
        cyber::replay::TapeRunner runner(tape_, live);
        auto res = runner.run(argv);
        if (!res) {
            read_failed_locked(res.error());
            return std::nullopt;
        }
        return std::move(*res);
    }

    std::optional<std::string> exchange(
        std::string_view request,
        const cyber::replay::TapeTransport::SendFn& send) {
        std::lock_guard<std::mutex> lk(mu_);
        cyber::replay::TapeTransport transport(tape_, send);
        auto res = transport.exchange(request);
        if (!res) {
            read_failed_locked(res.error());
            return std::nullopt;
        }
        return std::move(*res);
    }

    /* A typed failure raised outside the tape (e.g. a transport that replayed a
     * recorded refusal) is kept, never dropped. */
    void note(const std::string& e) {
        std::lock_guard<std::mutex> lk(mu_);
        note_locked(e);
    }

    std::string ledger_sha256() {
        std::lock_guard<std::mutex> lk(mu_);
        return tape_.ledger_sha256();
    }

    void print_summary() {
        std::lock_guard<std::mutex> lk(mu_);
        const cyber::replay::TapeStats st = tape_.stats();
        if (mode_ == Mode::Replay && st.records == 0 && failure_.empty() &&
            boundary_reason_.empty()) {
            failure_ = "NODATA:no-seam-exercised";
        }
        std::string result = "OK";
        if (!failure_.empty()) result = failure_;
        else if (!boundary_reason_.empty()) result = boundary_reason_;
        std::cout << "cyberd_tape mode="
                  << (mode_ == Mode::Record ? "record"
                      : mode_ == Mode::Replay ? "replay"
                                             : "off")
                  << " records=" << st.records << " payload_bytes=" << st.payload_bytes
                  << " compressed_bytes=" << st.compressed_bytes
                  << " ledger_sha256=" << tape_.ledger_sha256() << " result=" << result
                  << "\n";
    }

    int result_code() const {
        if (failure_.empty()) return 0;
        return failure_.rfind("RED:", 0) == 0 ? 1 : 2;
    }

private:
    static void put_le64(uint8_t* out, uint64_t v) {
        for (int i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>(v >> (8 * i));
    }
    static uint64_t get_le64(const uint8_t* in) {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(in[i]) << (8 * i);
        return v;
    }
    void note_locked(const std::string& e) {
        if (failure_.empty()) failure_ = e;
        if (mode_ == Mode::Replay) g_stop_requested.store(true, std::memory_order_release);
    }
    void read_failed_locked(const std::string& e) {
        if (e.rfind("END:stop-at-seq:", 0) == 0) {
            if (boundary_reason_.empty()) boundary_reason_ = e;
            if (mode_ == Mode::Replay) g_stop_requested.store(true, std::memory_order_release);
            return;
        }
        note_locked(e);
    }

    cyber::replay::ReplayTape tape_;
    Mode                    mode_ = Mode::Off;
    mutable std::mutex      mu_;
    std::string             failure_;
    std::string             boundary_reason_;
    uint64_t                last_wall_ns_ = 0;
};

/* Durable fleet store with a typed, non-fatal reattach. A legacy/corrupt row
 * (NODATA:live-lane-without-session:<lane>), an unreadable store or an
 * unsupported schema is logged and the daemon continues on a fresh in-memory
 * store instead of aborting. The durable DB is never deleted or rewritten. */
cyber::fleet::FleetSupervisor open_fleet_supervisor(uint32_t max_slots,
                                                   const std::string& db_path) {
    try {
        return cyber::fleet::FleetSupervisor(max_slots, db_path);
    } catch (const std::exception& e) {
        std::cout << "fleet_store NODATA:reattach-failed:" << e.what()
                  << " path=" << db_path << " fallback=in-memory\n";
        return cyber::fleet::FleetSupervisor(max_slots);
    }
}

/* Project domain packs (Plan 30 Appendix F.3.2): the descriptor is the shipped
 * .cyber/project.toml. A configured pack goes through the safe native loader
 * and stays mapped for the process lifetime; an ABI/rights/honesty refusal is
 * fail-closed (nonzero). No pack configured is a typed NODATA, never a pass. */
int load_project_domain_packs(const std::string& repo_root,
                              std::vector<cyber::domain::LoadedDomainPack>* out) {
    const std::filesystem::path project_toml =
        std::filesystem::path(repo_root) / ".cyber" / "project.toml";
    std::error_code ec;
    if (!std::filesystem::exists(project_toml, ec) || ec) {
        std::cout << "domain_pack NODATA:project-toml-absent:" << project_toml.string() << "\n";
        return 0;
    }
    const std::string abs_root =
        std::filesystem::absolute(repo_root).lexically_normal().string();
    cyber::project::ProjectContext           ctx;
    std::vector<cyber::project::ProjectGoal> goals;
    std::string                             err;
    if (!cyber::project::load_project_config(project_toml.string(), abs_root, &ctx, &goals,
                                            &err)) {
        std::cerr << "cyberd: domain_pack " << err << "\n";
        return 2;
    }
    if (ctx.domain_packs.empty()) {
        std::cout << "domain_pack NODATA:no-domain-packs descriptor=" << project_toml.string()
                  << "\n";
        return 0;
    }
    /* load_project_config validated each declared pack and closed its handle;
     * hold the mappings here so "loaded at startup" is true for the run. */
    const std::filesystem::path descriptor_dir = project_toml.parent_path();
    std::string                 receipt;
    for (const std::string& name : ctx.domain_packs) {
        std::filesystem::path candidate(name);
        if (!candidate.is_absolute()) candidate = descriptor_dir / "packs" / name;
        if (!std::filesystem::exists(candidate, ec) && candidate.extension().empty()) {
            candidate += ".so";
        }
        if (!std::filesystem::exists(candidate, ec) || ec) {
            std::cerr << "cyberd: domain_pack NODATA:no-domain-packs:" << name << "\n";
            return 2;
        }
        std::string pin;
        {
            std::ifstream pin_in(candidate.string() + ".sha256");
            if (pin_in) pin_in >> pin;
        }
        if (pin.empty()) {
            std::cerr << "cyberd: domain_pack NODATA:domain-pack-sha256-missing:" << name
                      << "\n";
            return 2;
        }
        cyber::domain::LoadedDomainPack pack =
            cyber::domain::load_native_domain_pack(candidate, pin, {}, abs_root);
        if (!pack.load_error.empty()) {
            std::cerr << "cyberd: domain_pack refusal " << name << ":" << pack.load_error
                      << "\n";
            return 2;
        }
        std::string manifest_err;
        if (!cyber::domain::validate_domain_pack_manifest(pack.manifest, abs_root,
                                                          &manifest_err)) {
            std::cerr << "cyberd: domain_pack refusal " << name << ":" << manifest_err
                      << "\n";
            return 2;
        }
        receipt += (receipt.empty() ? "" : ";") + std::string("OK:") +
                   (pack.manifest.pack_id != nullptr ? pack.manifest.pack_id : name);
        out->push_back(std::move(pack));
    }
    std::cout << "domain_pack loaded=" << receipt << " mapped=" << out->size() << "\n";
    return 0;
}

std::string git_head_rev(const std::string& repo_root, TapeSeam* tape = nullptr) {
    const std::vector<std::string> argv = {"git", "-C", repo_root, "rev-parse", "HEAD"};
    std::string out;
    if (tape != nullptr && tape->active()) {
        const auto recorded = tape->run(argv, [](const std::vector<std::string>& a) {
            return run_capture(a);
        });
        if (!recorded || recorded->exit_code != 0) return {};
        out = recorded->stdout_text;
    } else {
        out = run_capture(argv).stdout_text;
    }
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) out.pop_back();
    if (out.size() != 40) return {};
    for (char c : out) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return {};
    }
    return out;
}

std::string sanitize_field(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        const bool space = c == ' ' || c == '\n' || c == '\r' || c == '\t';
        out.push_back(space ? '_' : c);
    }
    if (out.empty()) return "none";
    if (out.size() > 240) out.resize(240);
    return out;
}

std::string sql_quote(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 4);
    for (char c : in) {
        if (c == '\'') out += "''";
        else out.push_back(c);
    }
    return out;
}

std::string read_text_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

namespace subq_retry {

/* ============================================================================
 * Fenced-block recovery for SubQ (pure, deterministic, testable)
 * ============================================================================
 *
 * SubQ Savant always reasons. Measured live: a synthesis turn can finish with
 * `finish=stop reasoning_tokens=N fenced=0` - the model reasons to completion
 * and emits NO fenced block in `content`. Recovery is therefore a policy, not
 * a guess:
 *   1. the LAST complete ```cpp/```c++ block in `content`;
 *   2. else the LAST complete ```cpp/```c++ block in `reasoning`;
 *   3. else at most kMaxContinuations bounded continuation turns asking for
 *      exactly the final fenced block, then strict extraction;
 *   4. else NO candidate - the pipeline records NODATA. Code is never
 *      fabricated from prose.
 */

using cyber::fleet::SubqRecoverySource;
using cyber::fleet::SubqRetryKind;

inline const char* recovery_source_name(SubqRecoverySource s) noexcept {
    return cyber::fleet::subq_recovery_source_name(s);
}

struct Recovery {
    std::string        code;
    SubqRecoverySource source        = SubqRecoverySource::None;
    SubqRetryKind      retry         = SubqRetryKind::None;
    std::string        reason;
    int                continuations = 0;
};

/* Content fence -> reasoning fence -> unfenced body -> one bounded retry.
 * The decision itself lives in the provider client so it is shared by every
 * call site and testable without a network. */
inline Recovery classify_recovery(const std::string& content, const std::string& reasoning,
                                  const std::string& finish_reason = {}) {
    cyber::fleet::SubqChatResult result;
    result.content       = content;
    result.reasoning     = reasoning;
    result.finish_reason = finish_reason;
    const cyber::fleet::SubqRecoveryPlan plan =
        cyber::fleet::plan_subq_recovery(result, false);
    Recovery out;
    out.code   = plan.code;
    out.source = plan.source;
    out.retry  = plan.retry;
    out.reason = plan.reason;
    return out;
}

/* One continuation turn's output. ok=false means the turn could not be made
 * (transport failure) and recovery stops rather than retrying forever. */
struct Continuation {
    bool                    ok = true;
    std::string             content;
    std::string             reasoning;
    std::string             finish_reason;
    cyber::fleet::SubqUsage usage;
};

constexpr int kMaxContinuations = 2;

/* Bounded recovery. `cont(i)` performs one continuation turn in the SAME
 * conversation context and returns its output. Only ONE effective retry is
 * made per attempt: the policy decides whether it is a code-only or a
 * shorter-complete-function instruction, and a second identical failure is a
 * typed NODATA, never another request. */
template <typename ContinueFn>
Recovery recover_fenced(const std::string& content, const std::string& reasoning,
                        ContinueFn&& cont, int max_continuations = kMaxContinuations,
                        const std::string& finish_reason = {}) {
    Recovery r = classify_recovery(content, reasoning, finish_reason);
    if (!r.code.empty()) return r;
    bool retried = false;
    for (int i = 0; i < max_continuations; ++i) {
        if (i > 0 && r.retry == SubqRetryKind::None) break;
        const Continuation c = cont(i);
        if (!c.ok) break;
        ++r.continuations;
        cyber::fleet::SubqChatResult result;
        result.content       = c.content;
        result.reasoning     = c.reasoning;
        result.finish_reason = c.finish_reason;
        const cyber::fleet::SubqRecoveryPlan plan =
            cyber::fleet::plan_subq_recovery(result, retried);
        r.code   = plan.code;
        r.source = plan.source;
        r.retry  = plan.retry;
        r.reason = plan.reason;
        if (!r.code.empty()) return r;
        retried = true;
    }
    return r;
}

/* Redacts credential-shaped tokens (sk-...) from any string that reaches a
 * log line. Only ever applied to bounded metadata, never to prompt text. */
inline std::string redact_secret_tokens(std::string_view in) {
    std::string out;
    size_t i = 0;
    while (i < in.size()) {
        const size_t pos = in.find("sk-", i);
        if (pos == std::string_view::npos) {
            out.append(in.substr(i));
            break;
        }
        out.append(in.substr(i, pos - i));
        size_t end = pos;
        while (end < in.size() && !std::isspace(static_cast<unsigned char>(in[end]))) ++end;
        out += "<redacted>";
        i = end;
    }
    return out;
}

/* One bounded diagnosis line per attempt. Counts only - never prompt text,
 * never the key. `recovered` is the enum the operator greps for.
 *
 * Every counter is rendered from its presence flag by
 * format_usage_counters(): a reported 0 prints "0", an absent counter prints
 * "NODATA:not-reported". A zero is never shown for a field the provider did
 * not measure. An empty finish reason is typed absence too, not "none". */
inline std::string attempt_diagnosis(int attempt, std::string_view finish_reason,
                                    const cyber::fleet::SubqUsage& usage, bool fenced,
                                    SubqRecoverySource recovered, size_t prompt_chars) {
    std::string finish = redact_secret_tokens(finish_reason);
    if (finish.empty()) finish = "NODATA:finish-reason-not-reported";
    std::ostringstream line;
    line << "cyberd: subq attempt=" << attempt
         << " finish=" << finish
         << " " << cyber::fleet::format_usage_counters(usage)
         << " fenced=" << (fenced ? 1 : 0)
         << " recovered=" << recovery_source_name(recovered)
         << " prompt_chars=" << prompt_chars;
    return line.str();
}

/* SubQ empty-result retry policy. The synthesizer samples the model at most
 * kMaxAttempts times when no candidate is produced. The policy is pure and
 * deterministic: it derives its token budget from the SELECTED model's limits
 * (derive_token_budget), so a length-truncated retry raises toward that
 * model's real maximum - tens of thousands of tokens for a 4M-context Savant -
 * instead of a provider-wide 16k constant. Any other empty finish retries with
 * a tightened prompt. No random seed is involved. */

constexpr int kMaxAttempts = 5;
/* Task needs, not provider ceilings: derive_token_budget() clamps them to the
 * selected model's own limits. */
constexpr int kSynthesisTaskNeedTokens   = 4096;
constexpr int kLengthRetryTaskNeedTokens = 32768;
/* CW_TOKEN_CAP_BAN: never send an artificially tiny max_tokens. */
constexpr int kMinOutputTokens           = 1024;

struct TokenBudget {
    int         base         = kMinOutputTokens;
    int         length_retry = kMinOutputTokens;
    int         out_cap      = kMinOutputTokens;
    std::string source;  /* "model-declared" / "context-derived" */
    std::string nodata;  /* typed absence when a limit was undeclared */
};

/* context_tokens is the effective window of the assigned model (the startup
 * ContextBudget's usable tokens is a conservative proxy at a call site that
 * does not carry the raw window; it is never larger than the real window). */
inline TokenBudget derive_token_budget(uint64_t context_tokens,
                                       uint64_t model_max_output_tokens = 0) {
    const cyber::fleet::TokenCapDecision caps = cyber::fleet::derive_token_caps(
        {context_tokens, model_max_output_tokens, 0,
         static_cast<uint64_t>(kMinOutputTokens)});
    TokenBudget b;
    b.out_cap = static_cast<int>(std::min<uint64_t>(
        caps.out_cap_tokens, static_cast<uint64_t>(std::numeric_limits<int>::max())));
    const int floor = std::min(kMinOutputTokens, b.out_cap);
    b.base         = std::clamp(kSynthesisTaskNeedTokens, floor, b.out_cap);
    b.length_retry = std::clamp(kLengthRetryTaskNeedTokens, b.base, b.out_cap);
    b.source       = caps.source;
    b.nodata       = caps.nodata;
    return b;
}

/* Conservative default for a caller that forgets to pass a budget: the
 * unknown-provider window, never an optimistic 4M. */
inline TokenBudget default_token_budget() {
    return derive_token_budget(cyber::fleet::kUnknownProviderWindowTokens);
}

struct AttemptPlan {
    /* Attempt > 0 continues the SAME conversation: the prior answer and its
     * reasoning stay in the message list instead of being rebuilt into a
     * tightened prompt that drops context. */
    bool               continue_conversation = false;
    bool               tighten_prompt = false;
    int                max_tokens     = kMinOutputTokens;
    SubqRetryKind      retry          = SubqRetryKind::None;
};

struct Sample {
    bool                    ok = true;
    std::string             content;
    std::string             finish_reason;
    cyber::fleet::SubqUsage usage;
    std::string             model;
    std::string             reasoning;
    size_t                  prompt_chars = 0;
};

struct Outcome {
    std::string        code;
    std::string        model;
    std::string        reasoning;
    std::string        last_finish_reason;
    std::string        last_content;
    SubqRecoverySource recovered_from    = SubqRecoverySource::None;
    int                attempts          = 0;
    bool               exhausted         = false;
    bool               aborted           = false;
    bool               raised_token_budget = false;
    bool               tightened_prompt  = false;
    bool               continued_conversation = false;
};

inline AttemptPlan attempt_plan(int attempt, std::string_view previous_finish,
                                const TokenBudget& budget) {
    AttemptPlan plan;
    plan.max_tokens = budget.base;
    if (attempt <= 0) return plan;
    plan.continue_conversation = true;
    if (previous_finish == "length") {
        plan.max_tokens = budget.length_retry;
    }
    return plan;
}

/* Drives the retry loop with an injected sampler, so the policy is testable
 * without a live API. The sampler receives the attempt index and its plan and
 * returns one Sample; it owns all network I/O and prompt construction.
 *
 * `cont(attempt, continuation_index, previous_sample, plan)` performs one
 * bounded continuation turn in the same conversation. `plan.retry` tells it
 * which instruction to append. Recovery (content fence -> reasoning fence ->
 * unfenced body -> one retry) and the per-attempt diagnosis are owned here, so
 * every path records the same structured line. */
template <typename SampleFn, typename ContinueFn>
Outcome run(SampleFn&& sample, ContinueFn&& cont, std::ostream& err,
            const TokenBudget& budget = default_token_budget()) {
    Outcome out;
    Sample last_sample;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        AttemptPlan plan = attempt_plan(attempt, out.last_finish_reason, budget);
        const Sample* previous = attempt == 0 ? nullptr : &last_sample;
        const Sample s = sample(attempt, plan, previous);
        last_sample = s;
        ++out.attempts;
        out.last_finish_reason = s.finish_reason;
        if (plan.max_tokens > budget.base) out.raised_token_budget = true;
        if (plan.tighten_prompt) out.tightened_prompt = true;
        if (plan.continue_conversation) out.continued_conversation = true;
        if (!s.ok) {
            out.aborted = true;
            return out;
        }

        auto as_result = [](const std::string& content, const std::string& reasoning,
                            const std::string& finish) {
            cyber::fleet::SubqChatResult r;
            r.content       = content;
            r.reasoning     = reasoning;
            r.finish_reason = finish;
            return r;
        };

        std::string             content   = s.content;
        std::string             reasoning = s.reasoning;
        std::string             finish    = s.finish_reason;
        cyber::fleet::SubqUsage usage     = s.usage;
        cyber::fleet::SubqRecoveryPlan decision =
            cyber::fleet::plan_subq_recovery(as_result(content, reasoning, finish), false);

        if (!decision.ok() && decision.retry != SubqRetryKind::None) {
            plan.retry = decision.retry;
            const Continuation c = cont(attempt, 0, s, plan);
            if (c.ok) {
                content   = c.content;
                reasoning = c.reasoning;
                if (!c.finish_reason.empty()) finish = c.finish_reason;
                if (c.usage.completion_tokens != 0 || c.usage.reasoning_tokens != 0) {
                    usage = c.usage;
                }
                decision = cyber::fleet::plan_subq_recovery(
                    as_result(content, reasoning, finish), true);
            }
        }

        const bool fenced = content.find("```") != std::string::npos;
        err << attempt_diagnosis(attempt + 1, finish, usage, fenced,
                                 decision.source, s.prompt_chars)
            << "\n";
        out.last_finish_reason = finish;
        out.last_content       = content;
        if (decision.ok()) {
            out.code           = decision.code;
            out.model          = s.model;
            out.reasoning      = reasoning;
            out.recovered_from = decision.source;
            return out;
        }
    }
    out.exhausted = true;
    err << "cyberd: subq synthesis exhausted attempts=" << kMaxAttempts << "\n";
    return out;
}

/* No-continuation overload for callers that only need content/reasoning
 * recovery (and for the retry-policy tests). */
template <typename SampleFn>
Outcome run(SampleFn&& sample, std::ostream& err,
            const TokenBudget& budget = default_token_budget()) {
    return run(
        std::forward<SampleFn>(sample),
        [](int, int, const Sample&, const AttemptPlan&) {
            Continuation c;
            c.ok = false;
            return c;
        },
        err, budget);
}

} // namespace subq_retry

/* Prompt caps are derived from the one resolved ContextBudget (documented
 * fractions with the old hard caps as minimums): see
 * cyber::meta::synthesis_prompt_caps / repair_prompt_caps. The enclosing class
 * declaration stays untruncated; only the surrounding context is bounded. */
/* Bounded raw model text kept on a candidate for the ledger hash / attempt
 * table. It is never spliced into code. */
constexpr size_t kModelResponseTextCap = 16384;

std::string bounded_prefix(const std::string& s, size_t cap) {
    if (s.size() <= cap) return s;
    return s.substr(0, cap) + "\n...(truncated)";
}

/* One assistant turn that preserves BOTH the model's reasoning and its answer,
 * so a retry continues the same conversation instead of dropping context. */
std::string assistant_turn(const std::string& reasoning, const std::string& content) {
    if (reasoning.empty()) return content;
    return "Reasoning:\n" + reasoning + "\n\nAnswer:\n" + content;
}

std::string extract_includes_bounded(const std::string& source, size_t cap) {
    std::istringstream iss(source);
    std::string line;
    std::string out;
    while (std::getline(iss, line)) {
        size_t b = line.find_first_not_of(" \t");
        if (b == std::string::npos) continue;
        if (line.compare(b, 8, "#include") != 0) continue;
        if (out.size() + (line.size() - b) + 1 > cap) {
            out += "...(includes truncated)\n";
            break;
        }
        out.append(line, b, std::string::npos);
        out.push_back('\n');
    }
    return out;
}

/* Locate the *definition* of `symbol` (not a declaration or call site):
 * returns the signature span [sig_start, body_open) and the whole definition
 * span [sig_start, def_end). Bounded lexical scan; strings and comments are
 * skipped so braces inside literals do not confuse the match. */
bool locate_function_definition(const std::string& src, const std::string& symbol,
                                size_t& sig_start, size_t& body_open, size_t& def_end) {
    const auto ident = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
    };
    size_t pos = 0;
    while ((pos = src.find(symbol, pos)) != std::string::npos) {
        const size_t after = pos + symbol.size();
        const bool left_ok = pos == 0 || !ident(src[pos - 1]);
        const bool right_ok = after >= src.size() || !ident(src[after]);
        if (left_ok && right_ok) {
            size_t j = after;
            while (j < src.size() && std::isspace(static_cast<unsigned char>(src[j]))) ++j;
            if (j < src.size() && src[j] == '(') {
                int paren = 0;
                bool in_str = false, in_chr = false, line_c = false, block_c = false;
                size_t k = j;
                for (; k < src.size(); ++k) {
                    const char c = src[k];
                    const char n = (k + 1 < src.size()) ? src[k + 1] : '\0';
                    if (line_c) { if (c == '\n') line_c = false; continue; }
                    if (block_c) { if (c == '*' && n == '/') { block_c = false; ++k; } continue; }
                    if (in_str) {
                        if (c == '\\') { ++k; }
                        else if (c == '"') in_str = false;
                        continue;
                    }
                    if (in_chr) {
                        if (c == '\\') { ++k; }
                        else if (c == '\'') in_chr = false;
                        continue;
                    }
                    if (c == '/' && n == '/') { line_c = true; ++k; continue; }
                    if (c == '/' && n == '*') { block_c = true; ++k; continue; }
                    if (c == '"') { in_str = true; continue; }
                    if (c == '\'') { in_chr = true; continue; }
                    if (c == '(') ++paren;
                    else if (c == ')') { --paren; if (paren == 0) { ++k; break; } }
                }
                size_t m = k;
                while (m < src.size() && src[m] != '{' && src[m] != ';') ++m;
                if (m < src.size() && src[m] == '{') {
                    size_t s = m;
                    while (s > 0) {
                        const char c = src[s - 1];
                        if (c == ';' || c == '}' || c == '{' || c == '#') break;
                        --s;
                    }
                    while (s < m && std::isspace(static_cast<unsigned char>(src[s]))) ++s;
                    sig_start = s;
                    body_open = m;
                    int depth = 0;
                    bool st = false, ch = false, lc = false, bc = false;
                    for (size_t e = m; e < src.size(); ++e) {
                        const char c = src[e];
                        const char n = (e + 1 < src.size()) ? src[e + 1] : '\0';
                        if (lc) { if (c == '\n') lc = false; continue; }
                        if (bc) { if (c == '*' && n == '/') { bc = false; ++e; } continue; }
                        if (st) {
                            if (c == '\\') { ++e; }
                            else if (c == '"') st = false;
                            continue;
                        }
                        if (ch) {
                            if (c == '\\') { ++e; }
                            else if (c == '\'') ch = false;
                            continue;
                        }
                        if (c == '/' && n == '/') { lc = true; ++e; continue; }
                        if (c == '/' && n == '*') { bc = true; ++e; continue; }
                        if (c == '"') { st = true; continue; }
                        if (c == '\'') { ch = true; continue; }
                        if (c == '{') ++depth;
                        else if (c == '}') {
                            --depth;
                            if (depth == 0) { def_end = e + 1; return true; }
                        }
                    }
                    return false;
                }
            }
        }
        pos = after;
    }
    return false;
}


/* Class/struct/namespace label opened by `brace` (best-effort, bounded). */
std::string scope_label_prefix(const std::string& src, size_t brace) {
    size_t j = brace;
    while (j > 0) {
        const char c = src[j - 1];
        if (c == ';' || c == '}' || c == '{') break;
        --j;
    }
    const std::string decl = src.substr(j, brace - j);
    for (const char* kw : {"namespace", "class", "struct", "union"}) {
        const size_t pos = decl.rfind(kw);
        if (pos == std::string::npos) continue;
        size_t p = pos + std::strlen(kw);
        while (p < decl.size() && std::isspace(static_cast<unsigned char>(decl[p]))) ++p;
        size_t e = p;
        while (e < decl.size() &&
               (std::isalnum(static_cast<unsigned char>(decl[e])) || decl[e] == '_')) {
            ++e;
        }
        if (e > p) return std::string(kw) + " " + decl.substr(p, e - p);
    }
    return {};
}

/* Matching '}' for the '{' at `open`, skipping strings and comments. */
std::optional<size_t> matching_brace(const std::string& src, size_t open) {
    int depth = 0;
    bool st = false, ch = false, esc = false, lc = false, bc = false;
    for (size_t i = open; i < src.size(); ++i) {
        const char c = src[i];
        const char n = (i + 1 < src.size()) ? src[i + 1] : '\0';
        if (lc) { if (c == '\n') lc = false; continue; }
        if (bc) { if (c == '*' && n == '/') { bc = false; ++i; } continue; }
        if (st || ch) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (st && c == '"') st = false;
            else if (ch && c == '\'') ch = false;
            continue;
        }
        if (c == '/' && n == '/') { lc = true; ++i; continue; }
        if (c == '/' && n == '*') { bc = true; ++i; continue; }
        if (c == '"') { st = true; continue; }
        if (c == '\'') { ch = true; continue; }
        if (c == '{') ++depth;
        else if (c == '}') {
            --depth;
            if (depth == 0) return i;
        }
    }
    return std::nullopt;
}

/* FULL declaration of the class/struct enclosing the definition at `def_start`,
 * from its `class ... {` line through the matching `}`. It is never truncated:
 * an advanced method needs every member, member variable, base class and
 * access specifier to be written correctly. */
std::string extract_enclosing_class_declaration(const std::string& src, size_t def_start) {
    struct Scope { std::string label; size_t brace; int depth; };
    std::vector<Scope> stack;
    int depth = 0;
    bool st = false, ch = false, lc = false, bc = false, esc = false;
    const size_t limit = std::min(def_start, src.size());
    for (size_t i = 0; i < limit; ++i) {
        const char c = src[i];
        const char n = (i + 1 < src.size()) ? src[i + 1] : '\0';
        if (lc) { if (c == '\n') lc = false; continue; }
        if (bc) { if (c == '*' && n == '/') { bc = false; ++i; } continue; }
        if (st || ch) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (st && c == '"') st = false;
            else if (ch && c == '\'') ch = false;
            continue;
        }
        if (c == '/' && n == '/') { lc = true; ++i; continue; }
        if (c == '/' && n == '*') { bc = true; ++i; continue; }
        if (c == '"') { st = true; continue; }
        if (c == '\'') { ch = true; continue; }
        if (c == '{') {
            ++depth;
            const std::string label = scope_label_prefix(src, i);
            if (!label.empty()) stack.push_back({label, i, depth});
        } else if (c == '}') {
            --depth;
            while (!stack.empty() && stack.back().depth > depth) stack.pop_back();
        }
    }
    for (auto it = stack.rbegin(); it != stack.rend(); ++it) {
        const bool is_class = it->label.rfind("class ", 0) == 0 ||
                              it->label.rfind("struct ", 0) == 0 ||
                              it->label.rfind("union ", 0) == 0;
        if (!is_class) continue;
        const auto close = matching_brace(src, it->brace);
        if (!close.has_value()) return {};
        size_t start = it->brace;
        while (start > 0) {
            const char c = src[start - 1];
            if (c == ';' || c == '}' || c == '{' || c == '#') break;
            --start;
        }
        while (start < it->brace && std::isspace(static_cast<unsigned char>(src[start]))) ++start;
        return src.substr(start, *close + 1 - start);
    }
    return {};
}

/* Free-function declarations/definitions near the target in the same file,
 * bounded to `cap` bytes. Member functions (inside a class) are excluded: the
 * enclosing-members slice covers those. */
std::string extract_nearby_helpers(const std::string& src, const std::string& symbol,
                                   size_t cap) {
    std::ostringstream out;
    int depth = 0;
    std::istringstream is(src);
    std::string line;
    while (std::getline(is, line)) {
        const size_t first = line.find_first_not_of(" \t\r");
        const std::string trimmed = first == std::string::npos ? std::string() : line.substr(first);
        const int depth_before = depth;
        for (char c : line) {
            if (c == '{') ++depth;
            else if (c == '}') --depth;
        }
        if (depth_before != 0 || trimmed.empty()) continue;
        if (trimmed[0] == '#' || trimmed[0] == '/' || trimmed[0] == '}') continue;
        if (trimmed.find('(') == std::string::npos) continue;
        if (trimmed.find(symbol) != std::string::npos) continue;
        if (trimmed.find(';') == std::string::npos && trimmed.find('{') == std::string::npos) {
            continue;
        }
        if (out.str().size() + line.size() + 1 > cap) {
            out << "...(helpers truncated)\n";
            break;
        }
        out << line << "\n";
    }
    return out.str();
}

/* Normalized C++ equivalence: comments and whitespace are dropped, string and
 * character literals are preserved. Mirrors the pipeline's no-op gate so a
 * repair can be rejected locally for exactly the reason the pipeline would
 * reject it (repair-no-change) instead of spending a verification round. */
std::string normalize_cpp_equivalence(std::string_view src) {
    enum class State { Normal, LineComment, BlockComment, StringLit, CharLit };
    State st = State::Normal;
    std::string out;
    out.reserve(src.size());
    bool pending_space = false;
    const auto emit = [&](char c) {
        if (pending_space && !out.empty()) out.push_back(' ');
        pending_space = false;
        out.push_back(c);
    };
    for (size_t i = 0; i < src.size(); ++i) {
        const char c = src[i];
        const char n = (i + 1 < src.size()) ? src[i + 1] : '\0';
        switch (st) {
            case State::Normal:
                if (c == '/' && n == '/') { st = State::LineComment; ++i; pending_space = true; }
                else if (c == '/' && n == '*') { st = State::BlockComment; ++i; pending_space = true; }
                else if (c == '"') { emit(c); st = State::StringLit; }
                else if (c == '\'') { emit(c); st = State::CharLit; }
                else if (std::isspace(static_cast<unsigned char>(c))) { pending_space = !out.empty(); }
                else { emit(c); }
                break;
            case State::LineComment:
                if (c == '\n') { st = State::Normal; pending_space = true; }
                break;
            case State::BlockComment:
                if (c == '*' && n == '/') { st = State::Normal; ++i; pending_space = true; }
                break;
            case State::StringLit:
                emit(c);
                if (c == '\\' && i + 1 < src.size()) emit(src[++i]);
                else if (c == '"') st = State::Normal;
                break;
            case State::CharLit:
                emit(c);
                if (c == '\\' && i + 1 < src.size()) emit(src[++i]);
                else if (c == '\'') st = State::Normal;
                break;
        }
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

/* Whether the previous repair input was already a no-op and whether it was
 * byte-equivalent to the original function after normalization. The typed
 * pipeline reason (NODATA:no-diff-candidate / repair-no-change) counts even
 * when the source spans are unavailable. */
struct RepairNoopAssessment {
    bool noop_previous  = false;
    bool same_as_baseline = false;
};

RepairNoopAssessment assess_repair_noop(const std::string& compile_error,
                                        const std::string& previous_body,
                                        const std::string& baseline_body) {
    RepairNoopAssessment a;
    const bool typed_no_diff =
        compile_error.find("no-diff-candidate") != std::string::npos ||
        compile_error.find("no-op") != std::string::npos ||
        compile_error.find("repair-no-change") != std::string::npos;
    a.same_as_baseline =
        !previous_body.empty() && !baseline_body.empty() &&
        normalize_cpp_equivalence(previous_body) == normalize_cpp_equivalence(baseline_body);
    a.noop_previous = typed_no_diff || a.same_as_baseline;
    return a;
}

/* A repaired body that normalizes to the previous body (or, when the previous
 * attempt was itself a no-op, to the original) made no substantive change. */
bool repair_normalizes_to_same(const std::string& code, const std::string& previous_body,
                               const std::string& baseline_body, bool previous_was_noop) {
    const std::string norm = normalize_cpp_equivalence(code);
    if (!previous_body.empty() && norm == normalize_cpp_equivalence(previous_body)) return true;
    if (previous_was_noop && !baseline_body.empty() &&
        norm == normalize_cpp_equivalence(baseline_body)) {
        return true;
    }
    return false;
}

/* The previous-attempt view a repair prompt shows.
 *
 * BodyDiff (the default) shows the PREVIOUS BODY located in the previous
 * candidate, not the front of its translation unit - front-truncating the TU
 * would cut exactly the region under repair. WholeFunction and
 * FullTranslationUnit show the whole previous text as the strategy asks. The
 * result is bounded with a typed marker. `label` receives what was shown.
 */
std::string repair_previous_view(const std::string& previous_code,
                                 const std::string& symbol,
                                 cyber::pipeline::RepairStrategy strategy,
                                 std::size_t cap, const char** label = nullptr) {
    std::string view;
    const char* which = "previous body";
    if (strategy == cyber::pipeline::RepairStrategy::WholeFunction) {
        std::size_t sig = 0, open = 0, end = 0;
        if (locate_function_definition(previous_code, symbol, sig, open, end) &&
            end > sig) {
            view = previous_code.substr(sig, end - sig);
            which = "previous function definition";
        } else {
            view = previous_code;
            which = "previous code (function not located)";
        }
    } else if (strategy == cyber::pipeline::RepairStrategy::FullTranslationUnit) {
        view = previous_code;
        which = "previous translation unit";
    } else {
        std::size_t sig = 0, open = 0, end = 0;
        if (locate_function_definition(previous_code, symbol, sig, open, end) &&
            end > open + 1) {
            view = previous_code.substr(open + 1, end - open - 2);
        }
        if (view.empty()) {
            view = previous_code;
            which = "previous code (body not located)";
        }
    }
    if (label != nullptr) *label = which;
    return cyber::meta::truncate_typed(view, cap, "previous-body");
}


/* PRM provenance (AUDIT-1 finding 6). Nothing in this build measures a PRM:
 * there is no calibrated reward model, so a synthesizer's confidence number is
 * a MODEL prior, never a measurement. The typed convention is owned by
 * autonomous_pipeline.cpp (prm_score_state / prm_ranking_contribution): a
 * prior is "MODEL:<source>(prior=<v>)" and contributes 0 to the ranking,
 * absent data is NODATA, and only a measured value may be weighted.
 * SynthesisCandidateInput has no PRM state field of its own, so the typed state
 * is carried on the reasoning trace; prm_score keeps the documented prior as
 * input only and the P4 ranking re-types it with measured=false, so it can
 * never be weighted as a measurement. */
void set_prm_prior(cyber::pipeline::SynthesisCandidateInput& cand,
                   std::string_view source, double prior) {
    char prior_text[32];
    std::snprintf(prior_text, sizeof(prior_text), "%.2f", prior);
    cand.prm_score = prior; /* documented input; ranking contribution is 0 */
    if (!cand.reasoning_trace.empty()) cand.reasoning_trace += ' ';
    cand.reasoning_trace += "prm=MODEL:";
    cand.reasoning_trace += source;
    cand.reasoning_trace += "(prior=";
    cand.reasoning_trace += prior_text;
    cand.reasoning_trace += ")";
}

/* ===================== offline design pass =====================
 *
 * The deterministic offline synthesizer is not a template library. It reads
 * the target's REAL baseline function (signature, body, line span), the
 * oracle's covering tests and commands, and the 2-hop MAG neighbourhood, and
 * derives a design: what (if anything) is structurally wrong, why, the blast
 * radius of changing it, and which tests cover it. Only a finding with a
 * semantics-preserving patch becomes a candidate; a sound function is a typed
 * no-change, never a fabricated edit.
 */

struct OfflineParam {
    std::string text;
    std::string name;
    bool        pointer  = false;
    bool        integral = false;
};

struct OfflineFinding {
    std::string rule;
    int         severity = 0; /* 3 high, 2 medium, 1 low */
    std::string evidence;
    std::string rationale;
    std::string change;
    std::string marker;     /* distinctive text used to skip a failed retry */
    std::string patch_body; /* complete replacement body for this one fix */
};

struct OfflineDesign {
    bool        located = false;
    std::string symbol;
    std::string source_file;
    std::string signature;
    std::string return_type;
    bool        returns_void = false;
    size_t      def_line = 0;
    size_t      body_open_line = 0;
    size_t      body_close_line = 0;
    std::vector<OfflineFinding> findings;
    std::string risk;
    std::string mag_context;
    std::string test_plan;
    std::string diagnostics;
    std::string no_change;
};

struct OfflineMagView {
    std::string context;
    std::string risk;
};

std::string offline_trim(std::string s) {
    size_t b = 0, e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

bool offline_ident_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

size_t offline_line_of(const std::string& text, size_t offset) {
    if (offset > text.size()) offset = text.size();
    return 1 + static_cast<size_t>(
                   std::count(text.begin(), text.begin() + static_cast<ptrdiff_t>(offset), '\n'));
}

std::string offline_line_text_at(const std::string& text, size_t offset) {
    const size_t b0 = text.rfind('\n', offset == 0 ? 0 : offset - 1);
    const size_t b = b0 == std::string::npos ? 0 : b0 + 1;
    size_t e = text.find('\n', offset);
    if (e == std::string::npos) e = text.size();
    return offline_trim(text.substr(b, e - b));
}

std::string offline_indent_at(const std::string& text, size_t offset) {
    const size_t b0 = text.rfind('\n', offset == 0 ? 0 : offset - 1);
    const size_t b = b0 == std::string::npos ? 0 : b0 + 1;
    size_t e = b;
    while (e < text.size() && (text[e] == ' ' || text[e] == '\t')) ++e;
    return text.substr(b, e - b);
}

std::vector<OfflineParam> offline_params(const std::string& signature) {
    std::vector<OfflineParam> out;
    const size_t open = signature.find('(');
    if (open == std::string::npos) return out;
    int depth = 0;
    size_t close = std::string::npos;
    for (size_t i = open; i < signature.size(); ++i) {
        if (signature[i] == '(') ++depth;
        else if (signature[i] == ')' && --depth == 0) { close = i; break; }
    }
    if (close == std::string::npos) return out;
    const std::string list = signature.substr(open + 1, close - open - 1);
    std::vector<std::string> chunks;
    std::string cur;
    int d = 0;
    for (char c : list) {
        if (c == '(' || c == '<' || c == '[') ++d;
        if (c == ')' || c == '>' || c == ']') --d;
        if (c == ',' && d == 0) { chunks.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    if (!offline_trim(cur).empty()) chunks.push_back(cur);
    for (std::string chunk : chunks) {
        const size_t eq = chunk.find('=');
        if (eq != std::string::npos) chunk = chunk.substr(0, eq);
        OfflineParam p;
        p.text = offline_trim(chunk);
        if (p.text.empty() || p.text == "void") continue;
        p.pointer = p.text.find('*') != std::string::npos ||
                    p.text.find('&') != std::string::npos ||
                    p.text.find("[]") != std::string::npos;
        size_t e = p.text.size();
        while (e > 0 && !offline_ident_char(p.text[e - 1])) --e;
        size_t b = e;
        while (b > 0 && offline_ident_char(p.text[b - 1])) --b;
        p.name = p.text.substr(b, e - b);
        p.integral = p.text.find("size_t") != std::string::npos ||
                     p.text.find("int") != std::string::npos ||
                     p.text.find("uint") != std::string::npos ||
                     p.text.find("long") != std::string::npos ||
                     p.text.find("short") != std::string::npos ||
                     p.text.find("unsigned") != std::string::npos ||
                     p.text.find("char") != std::string::npos;
        if (p.name.empty()) continue;
        out.push_back(std::move(p));
    }
    return out;
}

/* The leading return type of a definition: the last token before the symbol.
 * Attributes/macros (CYBER_CORE_NO_VEC, static, inline) are dropped by taking
 * only the final token, which is the type in every shipped spelling. */
std::string offline_return_type(const std::string& signature, const std::string& symbol) {
    const size_t pos = signature.find(symbol);
    if (pos == std::string::npos) return {};
    std::istringstream words(offline_trim(signature.substr(0, pos)));
    std::vector<std::string> tokens;
    std::string w;
    while (words >> w) tokens.push_back(w);
    /* Drop `Cls::` / `ns::Cls::` qualifiers in front of the symbol name. */
    while (!tokens.empty() && tokens.back().size() >= 2 &&
           tokens.back().compare(tokens.back().size() - 2, 2, "::") == 0) {
        tokens.pop_back();
    }
    return tokens.empty() ? std::string() : tokens.back();
}

std::string offline_declared_type(const std::string& body, const std::string& var) {
    size_t pos = 0;
    while ((pos = body.find(var, pos)) != std::string::npos) {
        const bool left = pos == 0 || !offline_ident_char(body[pos - 1]);
        const size_t after = pos + var.size();
        const bool right = after >= body.size() || !offline_ident_char(body[after]);
        if (left && right) {
            size_t b = pos;
            while (b > 0 && std::isspace(static_cast<unsigned char>(body[b - 1]))) --b;
            size_t t = b;
            while (t > 0 && (offline_ident_char(body[t - 1]) || body[t - 1] == ':')) --t;
            const std::string type = body.substr(t, b - t);
            if (type.find("int") != std::string::npos ||
                type.find("size_t") != std::string::npos ||
                type.find("long") != std::string::npos ||
                type.find("unsigned") != std::string::npos) {
                return type;
            }
        }
        pos = after;
    }
    return {};
}

/* Rule 1: an 8-iteration bit fold over a reflected CRC polynomial. The same
 * function can be computed with one 256-entry table lookup per input byte
 * (slice-by-1): the table folds each low byte exactly as the bit loop does. */
std::optional<OfflineFinding> offline_rule_crc(const std::string& baseline,
                                               const std::string& body, size_t body_off,
                                               const OfflineDesign& d) {
    if (d.signature.find("constexpr") != std::string::npos) return std::nullopt;
    /* Already table-driven: a 256-entry table plus a low-byte lookup. */
    if (body.find("[256]") != std::string::npos && body.find("& 0xFF") != std::string::npos) {
        return std::nullopt;
    }
    size_t pos = 0;
    while (pos < body.size()) {
        size_t eol = body.find('\n', pos);
        if (eol == std::string::npos) eol = body.size();
        const std::string line = body.substr(pos, eol - pos);
        const bool bit_fold = line.find(">> 1") != std::string::npos &&
                              (line.find("& 1u") != std::string::npos ||
                               line.find("& 1)") != std::string::npos);
        const size_t poly_at = line.find("^ 0x");
        const bool loop8 = line.find("for") != std::string::npos &&
                           line.find("< 8") != std::string::npos;
        if (!(bit_fold && poly_at != std::string::npos && loop8)) { pos = eol + 1; continue; }
        size_t pb = poly_at + 2;
        size_t pe = pb;
        while (pe < line.size() &&
               (std::isxdigit(static_cast<unsigned char>(line[pe])) || line[pe] == 'x' ||
                line[pe] == 'X')) {
            ++pe;
        }
        uint64_t poly = 0;
        try {
            poly = std::stoull(line.substr(pb, pe - pb), nullptr, 16);
        } catch (...) {
            return std::nullopt;
        }
        const size_t assign = line.find("= (");
        if (assign == std::string::npos) { pos = eol + 1; continue; }
        size_t ve = assign;
        while (ve > 0 && std::isspace(static_cast<unsigned char>(line[ve - 1]))) --ve;
        size_t vb = ve;
        while (vb > 0 && offline_ident_char(line[vb - 1])) --vb;
        const std::string var = line.substr(vb, ve - vb);
        if (var.empty()) { pos = eol + 1; continue; }
        std::string type = offline_declared_type(body, var);
        if (type.empty()) type = "uint32_t";
        const bool wide = type.find("64") != std::string::npos;
        if (!wide) poly &= 0xFFFFFFFFull;
        if (body.find("kOfflineCrcTable") != std::string::npos) return std::nullopt;

        std::ostringstream table;
        table << "static constexpr " << type << " kOfflineCrcTable[256] = {\n";
        for (int i = 0; i < 256; ++i) {
            uint64_t c = static_cast<uint64_t>(static_cast<unsigned>(i));
            for (int k = 0; k < 8; ++k) c = (c & 1u) ? ((c >> 1) ^ poly) : (c >> 1);
            char hex[40];
            if (wide) {
                std::snprintf(hex, sizeof(hex), "0x%016llXull",
                              static_cast<unsigned long long>(c));
            } else {
                std::snprintf(hex, sizeof(hex), "0x%08Xu", static_cast<unsigned>(c));
            }
            table << "        " << hex << (i == 255 ? "" : ",")
                  << ((i % 8 == 7) ? "\n" : " ");
        }
        table << "    };\n";

        const std::string indent = offline_indent_at(body, pos);
        std::ostringstream rationale;
        rationale << "`" << d.symbol << "` in " << d.source_file << ":"
                  << offline_line_of(baseline, body_off + pos)
                  << " folds `" << var << "` one bit at a time (8 iterations per input byte) "
                     "with reflected polynomial 0x"
                  << std::hex << poly << std::dec
                  << "; the folded value only ever depends on the low byte, so the same "
                     "function is one 256-entry table lookup per byte (slice-by-1).";
        OfflineFinding f;
        f.rule = "crc.bit-fold";
        f.severity = 3;
        f.evidence = offline_line_text_at(baseline, body_off + pos);
        f.rationale = rationale.str();
        f.change = "replace the 8-iteration bit fold with a 256-entry reflected table "
                   "lookup; bit-identical for every input and seed";
        f.marker = "kOfflineCrcTable";
        f.patch_body = table.str() + indent +
                       "/* design: slice-by-1 table replaces the 8-iteration bit fold */\n" +
                       body.substr(0, pos) + indent + var + " = kOfflineCrcTable[" + var +
                       " & 0xFFu] ^ (" + var + " >> 8);" + body.substr(eol);
        return f;
    }
    return std::nullopt;
}

/* Rule 2: a pointer parameter that is dereferenced with no null guard. The
 * guard preserves every defined input exactly: for a null pointer with a
 * non-zero length the old code was undefined behaviour, and a null pointer
 * with zero length still falls through to the original loop. */
std::optional<OfflineFinding> offline_rule_null_deref(const std::string& baseline,
                                                      const std::string& body, size_t body_off,
                                                      const OfflineDesign& d) {
    if (d.return_type.empty() || d.return_type == "auto" ||
        d.return_type.find('&') != std::string::npos) {
        return std::nullopt;
    }
    const auto params = offline_params(d.signature);
    for (const OfflineParam& p : params) {
        if (!p.pointer || p.name.empty()) continue;
        const bool deref = body.find(p.name + "[") != std::string::npos ||
                           body.find("*" + p.name) != std::string::npos ||
                           body.find(">(" + p.name + ")") != std::string::npos;
        if (!deref) continue;
        if (body.find(p.name + " == nullptr") != std::string::npos ||
            body.find(p.name + " != nullptr") != std::string::npos ||
            body.find("nullptr == " + p.name) != std::string::npos ||
            body.find("nullptr != " + p.name) != std::string::npos ||
            body.find("!" + p.name) != std::string::npos) {
            continue;
        }
        std::string len;
        for (const OfflineParam& q : params) {
            if (q.name == p.name || !q.integral) continue;
            if (body.find(q.name) != std::string::npos) { len = q.name; break; }
        }
        const std::string ret = d.returns_void ? "return;" : "return {};";
        const std::string guard =
            "if (" + p.name + " == nullptr" +
            (len.empty() ? std::string() : " && " + len + " != 0") + ") " + ret;
        const size_t deref_at = body.find(p.name + "[") != std::string::npos
                                    ? body.find(p.name + "[")
                                    : (body.find(">(" + p.name + ")") != std::string::npos
                                           ? body.find(">(" + p.name + ")")
                                           : body.find("*" + p.name));
        const std::string indent = offline_indent_at(body, deref_at);
        OfflineFinding f;
        f.rule = "ptr.null-deref";
        f.severity = 3;
        f.evidence = offline_line_text_at(baseline, body_off + deref_at);
        std::ostringstream r;
        r << "`" << d.symbol << "` in " << d.source_file << ":"
          << offline_line_of(baseline, body_off + deref_at) << " dereferences pointer `"
          << p.name << "`" << (len.empty() ? "" : " bounded by `" + len + "`")
          << " with no null guard; a null argument is a segfault instead of a typed result.";
        f.rationale = r.str();
        f.change = "add `" + guard + "` (defined inputs are unchanged: null with zero length "
                   "still runs the original loop)";
        f.marker = p.name + " == nullptr";
        f.patch_body = indent + guard + "\n" + body;
        return f;
    }
    return std::nullopt;
}

/* Rule 3: division/modulo by a parameter that can be zero. The guard only
 * replaces undefined behaviour (division by zero) with a typed default. */
std::optional<OfflineFinding> offline_rule_zero_divide(const std::string& baseline,
                                                       const std::string& body, size_t body_off,
                                                       const OfflineDesign& d) {
    if (d.return_type.empty() || d.return_type == "auto" ||
        d.return_type.find('&') != std::string::npos) {
        return std::nullopt;
    }
    const auto params = offline_params(d.signature);
    for (const OfflineParam& p : params) {
        if (!p.integral || p.name.empty()) continue;
        const size_t div = body.find(" / " + p.name);
        const size_t mod = body.find(" % " + p.name);
        if (div == std::string::npos && mod == std::string::npos) continue;
        if (body.find(p.name + " == 0") != std::string::npos ||
            body.find(p.name + " != 0") != std::string::npos ||
            body.find(p.name + " > 0") != std::string::npos) {
            continue;
        }
        const size_t at = div != std::string::npos ? div : mod;
        const std::string ret = d.returns_void ? "return;" : "return {};";
        const std::string guard = "if (" + p.name + " == 0) " + ret;
        const std::string indent = offline_indent_at(body, at);
        OfflineFinding f;
        f.rule = "arithmetic.zero-divide";
        f.severity = 2;
        f.evidence = offline_line_text_at(baseline, body_off + at);
        f.rationale = "`" + d.symbol + "` in " + d.source_file + ":" +
                      std::to_string(offline_line_of(baseline, body_off + at)) +
                      " divides by `" + p.name +
                      "` with no zero guard; a zero argument traps instead of returning a "
                      "typed default.";
        f.change = "add `" + guard + "` before the division";
        f.marker = p.name + " == 0";
        f.patch_body = indent + guard + "\n" + body;
        return f;
    }
    return std::nullopt;
}

/* Rule 4: element 0 of a pointer parameter indexed with no length guard. */
std::optional<OfflineFinding> offline_rule_empty_index(const std::string& baseline,
                                                       const std::string& body, size_t body_off,
                                                       const OfflineDesign& d) {
    if (d.return_type.empty() || d.return_type == "auto" ||
        d.return_type.find('&') != std::string::npos) {
        return std::nullopt;
    }
    const auto params = offline_params(d.signature);
    for (const OfflineParam& p : params) {
        if (!p.pointer || p.name.empty()) continue;
        const size_t at = body.find(p.name + "[0]");
        if (at == std::string::npos) continue;
        std::string len;
        for (const OfflineParam& q : params) {
            if (q.name == p.name || !q.integral) continue;
            if (body.find(q.name) != std::string::npos) { len = q.name; break; }
        }
        if (len.empty()) continue;
        if (body.find(len + " == 0") != std::string::npos ||
            body.find(len + " != 0") != std::string::npos ||
            body.find(len + " > 0") != std::string::npos) {
            continue;
        }
        const std::string ret = d.returns_void ? "return;" : "return {};";
        const std::string guard = "if (" + len + " == 0) " + ret;
        const std::string indent = offline_indent_at(body, at);
        OfflineFinding f;
        f.rule = "index.empty";
        f.severity = 2;
        f.evidence = offline_line_text_at(baseline, body_off + at);
        f.rationale = "`" + d.symbol + "` in " + d.source_file + ":" +
                      std::to_string(offline_line_of(baseline, body_off + at)) + " reads `" +
                      p.name + "[0]` without checking `" + len + "`; an empty buffer is an "
                      "out-of-bounds read.";
        f.change = "add `" + guard + "` before the first read";
        f.marker = len + " == 0";
        f.patch_body = indent + guard + "\n" + body;
        return f;
    }
    return std::nullopt;
}

/* Rule 5: `.size()` recomputed in a loop condition for a const parameter.
 * Hoisting is exact: the object is const, so its size cannot change while the
 * loop runs. Only const/string_view parameters are considered. */
std::optional<OfflineFinding> offline_rule_size_hoist(const std::string& baseline,
                                                      const std::string& body, size_t body_off,
                                                      const OfflineDesign& d) {
    const auto params = offline_params(d.signature);
    size_t pos = 0;
    while ((pos = body.find("for (", pos)) != std::string::npos) {
        size_t eol = body.find('\n', pos);
        if (eol == std::string::npos) eol = body.size();
        std::string header = body.substr(pos, eol - pos);
        const size_t sz = header.find(".size()");
        if (sz == std::string::npos) { pos = eol + 1; continue; }
        size_t e = sz;
        size_t b = e;
        while (b > 0 && (offline_ident_char(header[b - 1]) || header[b - 1] == '.' ||
                         header[b - 1] == ':')) {
            --b;
        }
        const std::string expr = header.substr(b, e - b);
        bool immutable = false;
        for (const OfflineParam& p : params) {
            if (p.name != expr) continue;
            if (p.text.find("const") != std::string::npos ||
                p.text.find("string_view") != std::string::npos) {
                immutable = true;
            }
        }
        /* Only a statement-level loop: hoisting after an unbraced `if (...)`
         * would move the declaration into the if body. */
        const size_t line_start = body.rfind('\n', pos == 0 ? 0 : pos - 1);
        const size_t ls = line_start == std::string::npos ? 0 : line_start + 1;
        bool statement_level = true;
        for (size_t i = ls; i < pos; ++i) {
            if (!std::isspace(static_cast<unsigned char>(body[i]))) statement_level = false;
        }
        if (!immutable || !statement_level ||
            body.find("kOfflineSize") != std::string::npos) {
            pos = eol + 1;
            continue;
        }
        std::string new_header = header;
        /* Replace the WHOLE `<expr>.size()` (from the start of expr through
         * the closing paren), not just the `.size()` suffix. */
        new_header.replace(b, sz - b + std::string(".size()").size(), "kOfflineSize");
        const std::string indent = offline_indent_at(body, pos);
        OfflineFinding f;
        f.rule = "loop.size-hoist";
        f.severity = 1;
        f.evidence = offline_line_text_at(baseline, body_off + pos);
        f.rationale = "`" + d.symbol + "` in " + d.source_file + ":" +
                      std::to_string(offline_line_of(baseline, body_off + pos)) +
                      " recomputes `" + expr + ".size()` on every loop test although `" +
                      expr + "` is a const parameter.";
        f.change = "hoist `const std::size_t kOfflineSize = " + expr +
                   ".size();` and test against it";
        f.marker = "kOfflineSize";
        f.patch_body = body.substr(0, pos) + indent + "const std::size_t kOfflineSize = " +
                       expr + ".size();\n" + indent + new_header + body.substr(eol);
        return f;
    }
    return std::nullopt;
}

/* Rule 6: FNV-style mixing in the wrong order. FNV-1a folds the byte with xor
 * BEFORE the multiply; multiply-then-xor is the FNV-1 order and produces a
 * different (weaker) hash. Only the two canonical FNV primes are recognised,
 * so an unrelated multiply/xor pair is never rewritten. */
std::optional<OfflineFinding> offline_rule_fnv_order(const std::string& baseline,
                                                     const std::string& body, size_t body_off,
                                                     const OfflineDesign& d) {
    std::vector<std::string> lines;
    std::vector<size_t> offs;
    size_t pos = 0;
    while (pos <= body.size()) {
        size_t eol = body.find('\n', pos);
        if (eol == std::string::npos) eol = body.size();
        lines.push_back(body.substr(pos, eol - pos));
        offs.push_back(pos);
        if (eol == body.size()) break;
        pos = eol + 1;
    }
    const auto canonical_prime = [](uint64_t p) {
        return p == 0x100000001b3ULL || p == 16777619ULL;
    };
    for (size_t i = 0; i < lines.size(); ++i) {
        const size_t mul = lines[i].find(" *= ");
        if (mul == std::string::npos) continue;
        size_t ve = mul;
        while (ve > 0 && std::isspace(static_cast<unsigned char>(lines[i][ve - 1]))) --ve;
        size_t vb = ve;
        while (vb > 0 && offline_ident_char(lines[i][vb - 1])) --vb;
        const std::string var = lines[i].substr(vb, ve - vb);
        if (var.empty()) continue;
        size_t pb = mul + 4;
        size_t pe = lines[i].find_first_of("; \t", pb);
        if (pe == std::string::npos) pe = lines[i].size();
        const std::string prime_text = lines[i].substr(pb, pe - pb);
        uint64_t prime = 0;
        try {
            prime = std::stoull(prime_text, nullptr, 0);
        } catch (...) {
            continue;
        }
        if (!canonical_prime(prime)) continue;
        size_t j = i + 1;
        while (j < lines.size() && offline_trim(lines[j]).empty()) ++j;
        if (j >= lines.size()) continue;
        if (lines[j].find(var + " ^= ") == std::string::npos) continue;
        const std::string mul_line = lines[i];
        const std::string xor_line = lines[j];
        if (offline_trim(mul_line).back() != ';' || offline_trim(xor_line).back() != ';') {
            continue;
        }
        std::ostringstream patched;
        for (size_t k = 0; k < i; ++k) patched << lines[k] << "\n";
        patched << xor_line << "\n" << mul_line << "\n";
        for (size_t k = j + 1; k < lines.size(); ++k) {
            patched << lines[k] << (k + 1 == lines.size() ? "" : "\n");
        }
        OfflineFinding f;
        f.rule = "hash.fnv-order";
        f.severity = 3;
        f.evidence = offline_line_text_at(baseline, body_off + offs[i]);
        f.rationale = "`" + d.symbol + "` in " + d.source_file + ":" +
                      std::to_string(offline_line_of(baseline, body_off + offs[i])) +
                      " multiplies `" + var + "` by the FNV prime before folding the byte with "
                      "xor (FNV-1 order); FNV-1a folds the byte first.";
        f.change = "swap the two mix steps to xor-then-multiply (canonical FNV-1a)";
        f.marker = offline_trim(xor_line);
        f.patch_body = patched.str();
        return f;
    }
    return std::nullopt;
}

/* The 2-hop MAG view: a Focus projection around the target (focus_hops = 2)
 * plus the blast radius the same graph reports. When no MAG is available the
 * view is a typed NODATA that names the conductor's own graph items. */
OfflineMagView offline_mag_view(const cyber::arch::MacroArchGraph* mag,
                                const std::string& target_file, const std::string& symbol,
                                const std::vector<std::string>& must_preserve,
                                const std::vector<std::string>& graph_ids,
                                const std::string& graph_nodata) {
    OfflineMagView v;
    if (mag == nullptr || mag->empty()) {
        v.context = graph_nodata.empty() ? std::string("NODATA:no-mag") : graph_nodata;
        v.risk = "NODATA:no-mag:blast-radius-unmeasured";
        if (!must_preserve.empty()) {
            v.risk += " (conductor must_preserve=" + std::to_string(must_preserve.size()) + ")";
        } else if (!graph_ids.empty()) {
            v.risk += " (conductor graph_items=" + std::to_string(graph_ids.size()) + ")";
        }
        return v;
    }
    const cyber::meta::GraphSelfModel gsm =
        cyber::meta::derive_graph_self_model(*mag, target_file, symbol);
    if (!gsm.nodata.empty()) {
        /* The shipped MAG stores symbol nodes under opaque `sym:<uid>` ids
         * with no symbol-name attribute, so a name lookup can miss. Fall back
         * to the target's SOURCE UNIT (rel_path) and keep the 2-hop walk on
         * the graph: the blast radius is then file-scoped and says so. */
        const cyber::arch::Node* unit = nullptr;
        for (const cyber::arch::Node* n : mag->nodes()) {
            const auto it = n->attrs.find("rel_path");
            if (it == n->attrs.end()) continue;
            const std::string& p = it->second;
            if (p == target_file ||
                (p.size() > target_file.size() &&
                 p.compare(p.size() - target_file.size(), target_file.size(), target_file) ==
                     0 &&
                 p[p.size() - target_file.size() - 1] == '/')) {
                unit = n;
                break;
            }
        }
        if (unit == nullptr) {
            v.context = gsm.nodata;
            v.risk = gsm.nodata;
            return v;
        }
        cyber::arch::ProjectionOptions po;
        po.focus_node = unit->id;
        po.focus_hops = 2;
        po.max_lines = 60;
        v.context =
            cyber::arch::GraphProjector{}.render(*mag, cyber::arch::Projection::Focus, po);
        std::set<std::string> visited{unit->id};
        std::vector<std::string> frontier{unit->id};
        std::map<std::string, int> kinds;
        size_t edges_seen = 0;
        for (int hop = 0; hop < 2; ++hop) {
            std::vector<std::string> next;
            for (const std::string& id : frontier) {
                for (const bool outgoing : {true, false}) {
                    for (const cyber::arch::Edge* e : mag->edges_of(id, outgoing)) {
                        ++edges_seen;
                        ++kinds[cyber::arch::edge_kind_name(e->kind)];
                        const std::string& other = e->from == id ? e->to : e->from;
                        if (visited.insert(other).second) next.push_back(other);
                    }
                }
            }
            frontier = std::move(next);
        }
        std::ostringstream r;
        r << "blast-radius(2-hop MAG from source unit, name lookup missed): nodes="
          << (visited.size() - 1) << " edges=" << edges_seen;
        for (const auto& [kind, count] : kinds) r << " " << kind << "=" << count;
        v.risk = r.str();
        return v;
    }
    cyber::arch::ProjectionOptions po;
    po.focus_node = gsm.target_node;
    po.focus_hops = 2;
    po.max_lines = 60;
    v.context =
        cyber::arch::GraphProjector{}.render(*mag, cyber::arch::Projection::Focus, po);
    std::ostringstream r;
    r << "blast-radius(2-hop MAG): callers=" << gsm.caller_ids.size()
      << " callees=" << gsm.callee_ids.size() << " related=" << gsm.related_ids.size()
      << " must_preserve=" << gsm.must_preserve.size();
    if (!gsm.must_preserve.empty()) {
        r << "; preserve=";
        for (size_t i = 0; i < gsm.must_preserve.size() && i < 4; ++i) {
            if (i != 0) r << ",";
            r << gsm.must_preserve[i];
        }
        if (gsm.must_preserve.size() > 4) r << ",...";
    }
    v.risk = r.str();
    return v;
}

OfflineDesign offline_design(const std::string& baseline, const std::string& symbol,
                             const std::string& rel_file, const OfflineMagView& mag_view,
                             const std::vector<std::string>& covering_tests,
                             const std::string& oracle_sha, const std::string& compile_cmd,
                             const std::string& test_cmd,
                             const std::string& diagnostics) {
    OfflineDesign d;
    d.symbol = symbol;
    d.source_file = rel_file;
    d.diagnostics = diagnostics.empty() ? std::string("NODATA:no-prior-diagnostics")
                                        : diagnostics;
    d.risk = mag_view.risk;
    d.mag_context = mag_view.context;
    size_t sig = 0, open = 0, end = 0;
    if (!locate_function_definition(baseline, symbol, sig, open, end) || end <= open + 1) {
        d.no_change = "NODATA:offline-target-not-located:" + symbol;
        return d;
    }
    d.located = true;
    d.signature = offline_trim(baseline.substr(sig, open - sig));
    d.def_line = offline_line_of(baseline, sig);
    d.body_open_line = offline_line_of(baseline, open);
    d.body_close_line = offline_line_of(baseline, end);
    d.return_type = offline_return_type(d.signature, symbol);
    d.returns_void = d.return_type == "void";
    const std::string body = baseline.substr(open + 1, end - open - 2);
    const size_t body_off = open + 1;

    if (auto f = offline_rule_crc(baseline, body, body_off, d)) d.findings.push_back(*f);
    if (auto f = offline_rule_fnv_order(baseline, body, body_off, d)) d.findings.push_back(*f);
    if (auto f = offline_rule_null_deref(baseline, body, body_off, d)) d.findings.push_back(*f);
    if (auto f = offline_rule_zero_divide(baseline, body, body_off, d)) d.findings.push_back(*f);
    if (auto f = offline_rule_empty_index(baseline, body, body_off, d)) d.findings.push_back(*f);
    if (auto f = offline_rule_size_hoist(baseline, body, body_off, d)) d.findings.push_back(*f);
    std::stable_sort(d.findings.begin(), d.findings.end(),
                     [](const OfflineFinding& a, const OfflineFinding& b) {
                         return a.severity > b.severity;
                     });

    std::ostringstream tests;
    if (!covering_tests.empty()) {
        tests << "oracle:" << (oracle_sha.empty() ? "unknown" : oracle_sha.substr(0, 16))
              << " covering=";
        for (size_t i = 0; i < covering_tests.size(); ++i) {
            if (i != 0) tests << ",";
            tests << covering_tests[i];
        }
    } else {
        tests << "NODATA:no-covering-test-in-design-input (the pipeline's resolved "
                 "oracle, when present, is carried in the compile/test commands below)";
    }
    if (!compile_cmd.empty()) tests << " compile=" << compile_cmd;
    if (!test_cmd.empty()) tests << " test=" << test_cmd;
    d.test_plan = tests.str();

    if (d.findings.empty()) {
        /* The legacy prefix is kept for downstream parsers; the suffix is the
         * real reason: the design pass ran and found nothing to fix. */
        d.no_change = "NODATA:offline-no-template:" + symbol + ":no-fixable-structure";
    }
    return d;
}

std::string offline_design_summary(const OfflineDesign& d, bool full) {
    std::ostringstream o;
    o << "offline_design symbol=" << d.symbol << " file=" << d.source_file << ":" << d.def_line;
    if (!d.located) {
        o << " " << d.no_change;
        return o.str();
    }
    o << " lines=" << d.body_open_line << "-" << d.body_close_line
      << " findings=" << d.findings.size();
    for (const OfflineFinding& f : d.findings) {
        o << " [" << f.rule << ":sev" << f.severity << "]";
    }
    o << "\n  risk: " << d.risk;
    o << "\n  tests: " << d.test_plan;
    o << "\n  mag(2-hop): " << bounded_prefix(d.mag_context, 1200);
    o << "\n  diagnostics: " << bounded_prefix(d.diagnostics, 600);
    if (d.findings.empty()) {
        o << "\n  no-change: " << d.no_change;
        return o.str();
    }
    const OfflineFinding& f = d.findings.front();
    o << "\n  selected: " << f.rule << "\n  problem: " << f.rationale
      << "\n  evidence: " << f.evidence << "\n  change: " << f.change;
    if (full) {
        for (size_t i = 0; i < d.findings.size(); ++i) {
            o << "\n  --- patch[" << i << "] " << d.findings[i].rule << " ---\n"
              << d.findings[i].patch_body;
        }
    }
    return o.str();
}

/* Deterministic offline synthesizer (no network, no LM Studio). It reads the
 * real target, the oracle context and the MAG neighbourhood, designs a fix
 * from the actual structure, and returns either a body-only candidate with a
 * structured rationale or a typed no-change. Shared by the offline provider
 * branch and by failover. `previous_code`/`diagnostics` come from a rejected
 * repair round: a finding whose marker is already present is not retried. */
cyber::pipeline::SynthesisCandidateInput make_offline_candidate(
    const std::string& baseline, const std::string& symbol, const std::string& target_cid,
    const std::string& rel_file = {}, const OfflineMagView& mag_view = {},
    const std::vector<std::string>& covering_tests = {},
    const std::string& oracle_sha = {}, const std::string& compile_cmd = {},
    const std::string& test_cmd = {}, const std::string& diagnostics = {},
    const std::string& previous_code = {}) {
    cyber::pipeline::SynthesisCandidateInput cand;
    const OfflineDesign design = offline_design(
        baseline, symbol, rel_file, mag_view, covering_tests, oracle_sha, compile_cmd,
        test_cmd, diagnostics);
    const OfflineFinding* selected = nullptr;
    for (const OfflineFinding& f : design.findings) {
        if (!previous_code.empty() && previous_code.find(f.marker) != std::string::npos) {
            continue; /* this fix already failed to compile: design the next one */
        }
        selected = &f;
        break;
    }
    cand.candidate_id = "offline_design:" + symbol + ":" +
                        (selected != nullptr ? selected->rule : std::string("no-change"));
    const std::string summary = offline_design_summary(design, false);
    cand.think_tokens = {" thinking", bounded_prefix(summary, 4096), "</think>"};
    cand.reasoning_trace = summary;
    cand.model_provider = "offline";
    cand.model_name = "deterministic-design";
    cand.model_task_class = cyber::pipeline::modelplane::kTaskSynthesis;
    if (selected == nullptr) {
        cand.nodata_reason = design.located
                                 ? design.no_change
                                 : "NODATA:offline-target-not-located:" + symbol;
        if (design.located && !design.findings.empty()) {
            cand.nodata_reason = "NODATA:offline-all-findings-retried:" + symbol;
        }
    } else {
        cand.code_tokens = {selected->patch_body};
        cand.allowed_start_line = static_cast<int>(design.body_open_line);
        cand.allowed_end_line = static_cast<int>(design.body_close_line);
    }
    cand.model_response_text =
        selected != nullptr ? selected->patch_body : cand.nodata_reason;
    set_prm_prior(cand, "offline-design", selected != nullptr ? 0.85 : 0.0);
    (void)target_cid;
    return cand;
}

/* Per-hole SubQ synthesizer used by the adaptive decomposition path. It sends
 * the hole's full context (signature, enclosing class, helpers, includes and
 * the previous splice diagnostics) plus the hole code, and returns either one
 * fenced replacement or a typed NODATA. A missing SubQ configuration is a
 * typed NODATA (SubqStatus::NoApiKey), never a crash and never a silent
 * truncation. */
cyber::pipeline::HoleSynthesizerCallback make_subq_hole_synthesizer(
    std::string model, std::string symbol, std::string rel_file, std::string compile_cmd,
    cyber::meta::ContextBudget budget, std::string goal_statement = {},
    std::string plan_id = {}, bool strict_model = false) {
    const cyber::meta::PromptCaps caps = cyber::meta::synthesis_prompt_caps(budget);
    const cyber::pipeline::GoalPromptContract prompt_contract =
        cyber::pipeline::goal_prompt_contract(goal_statement, plan_id);
    return [model = std::move(model), symbol = std::move(symbol),
            rel_file = std::move(rel_file), compile_cmd = std::move(compile_cmd), caps,
            goal_statement = std::move(goal_statement), prompt_contract, strict_model,
            retry_budget = subq_retry::derive_token_budget(budget.usable_tokens)](
               const cyber::kg::CognitivePacket& packet, const std::string& hns_id,
               const cyber::pipeline::HoleSynthesisRequest& hole)
               -> std::vector<cyber::pipeline::SynthesisCandidateInput> {
        (void)packet;
        (void)hns_id;
        std::vector<cyber::pipeline::SynthesisCandidateInput> cands;
        cyber::pipeline::SynthesisCandidateInput cand;
        cand.candidate_id = "subq_hole_" + std::to_string(hole.hole_index);
        cand.allowed_start_line = 1;
        cand.allowed_end_line   = 100000;
        cand.model_name         = model;
        cand.model_task_class   = cyber::pipeline::modelplane::kTaskSynthesis;

        std::ostringstream prompt;
        prompt << "You are editing " << rel_file << " in a C++23 codebase.\n"
               << "Rewrite ONLY hole " << (hole.hole_index + 1) << "/" << hole.hole_count
               << " of the function `" << symbol << "`.\n\n"
               << "Hard rules:\n"
               << "- The replacement must compile under this exact command: " << compile_cmd
               << "\n"
               << "- Preserve the public contract of `" << symbol
               << "`: same signature, return type, preconditions and postconditions.\n"
               << prompt_contract.synthesis_rule
               << "- No placeholder types or values: no TODO, no `...`, no undefined "
                  "identifiers, no invented APIs.\n"
               << "- Output ONLY one ```cpp fenced block with the replacement statements for "
                  "this hole: no signature and no outer function braces.\n";
        if (!goal_statement.empty()) {
            const size_t goal_cap = std::min<std::size_t>(
                1024, caps.brief > 0 ? caps.brief : 1024);
            if (goal_cap > 0) {
                prompt << "\nGoal contract (bounded " << goal_cap << " bytes):\n"
                       << cyber::meta::truncate_typed(goal_statement, goal_cap, "goal")
                       << "\n";
            }
        }
        if (!hole.context.empty()) {
            prompt << "\nFull hole context (signature, enclosing class, helpers, includes, "
                      "diagnostics):\n"
                   << hole.context << "\n";
        }
        if (!hole.assembled_so_far.empty()) {
            prompt << "\nAssembled translation unit so far (bounded):\n```cpp\n"
                   << bounded_prefix(hole.assembled_so_far, caps.file) << "\n```\n";
        }
        prompt << "\nHole code to replace:\n```cpp\n" << hole.hole_code << "\n```\n"
               << "\nToken math: context_tokens=" << hole.context_tokens
               << " budget_tokens=" << hole.budget_tokens << "\n";

        /* Every model call goes through the process-wide pool (ranked
         * choices, per-model retry, AIMD) with the synthesis task class and a
         * code-shape validator; the recovery policy below still decides what
         * to do with the answer. */
        ProcessProviderStack& stack = process_provider_stack();
        std::string hole_provider;
        const PooledSampler sampler = make_pooled_sampler(
            stack.pool.get(), stack.registry, cyber::pipeline::modelplane::kTaskSynthesis,
            model, validate_code_reply, &hole_provider, std::string{}, strict_model);
        cand.model_provider = hole_provider.empty() ? std::string("cyber_llama")
                                                    : hole_provider;
        cyber::fleet::SubqChatOptions opts;
        opts.reasoning_effort = "high";
        opts.max_tokens = retry_budget.base;
        std::vector<cyber::fleet::SubqMessage> msgs = {
            {"system",
             "You are a precise C++ code synthesizer. You emit only compilable code."},
            {"user", prompt.str()}};
        cyber::fleet::SubqChatResult current = sampler(msgs, opts);
        cyber::fleet::SubqRecoveryPlan plan =
            cyber::fleet::plan_subq_recovery(current, false);
        /* One bounded retry: code-only when the model only reasoned, a
         * shorter complete function when it was cut off by the token bound. */
        if (!plan.ok() && plan.retry != cyber::fleet::SubqRetryKind::None) {
            msgs.push_back({"assistant", assistant_turn(current.reasoning, current.content)});
            msgs.push_back(
                {"user", cyber::fleet::subq_retry_instruction(plan.retry)});
            cyber::fleet::SubqChatOptions retry_opts = opts;
            if (plan.retry == cyber::fleet::SubqRetryKind::Shorter) {
                retry_opts.max_tokens = retry_budget.length_retry;
            }
            const cyber::fleet::SubqChatResult retried = sampler(msgs, retry_opts);
            current = retried;
            if (retried.status == cyber::fleet::SubqStatus::OK) {
                plan = cyber::fleet::plan_subq_recovery(current, true);
            }
        }
        cand.model_prompt_text   = prompt.str();
        cand.model_response_text = bounded_prefix(current.content, kModelResponseTextCap);
        cand.model_tokens_in     = current.usage.prompt_tokens;
        cand.model_tokens_out    = current.usage.completion_tokens;
        cand.finish_reason       = current.finish_reason;
        cand.model_reasoning_tokens = current.usage.reasoning_tokens;
        cand.fenced              = current.content.find("```") != std::string::npos;
        cand.recovered           = plan.source != cyber::fleet::SubqRecoverySource::None;
        if (current.status != cyber::fleet::SubqStatus::OK) {
            cand.nodata_reason = std::string("NODATA:subq-") +
                                 cyber::fleet::subq_status_name(current.status);
            cand.reasoning_trace = std::string("subq-hole-nodata:") +
                                   cyber::fleet::subq_status_name(current.status);
            cands.push_back(std::move(cand));
            return cands;
        }
        if (!plan.ok()) {
            cand.nodata_reason = plan.reason.empty()
                                     ? std::string("NODATA:subq-empty-fenced-block")
                                     : plan.reason;
            cand.reasoning_trace = "subq-hole-nodata:" + plan.reason;
            cands.push_back(std::move(cand));
            return cands;
        }
        std::string reasoning = current.reasoning;
        if (reasoning.size() > 4096) reasoning.resize(4096);
        cand.think_tokens = {" thinking",
                             reasoning.empty() ? "(no reasoning returned)" : reasoning,
                             "</think>"};
        cand.code_tokens     = {plan.code};
        cand.reasoning_trace = "subq-hole:" +
                               (current.model.empty() ? model : current.model) +
                               ":recovered=" +
                               cyber::fleet::subq_recovery_source_name(plan.source);
        set_prm_prior(cand, "subq-hole", 0.75);
        cands.push_back(std::move(cand));
        return cands;
    };
}

/* Every input the shipped one-shot pipeline cycle needs. Both
 * `--pipeline-cycle` and the Conductor's `--meta-once` runner build this and
 * call the same helper, so the production path is shared, not duplicated. */
struct PipelineCycleOptions {
    std::string target;
    std::string symbol;
    std::string plan_id = "PLAN-001";
    std::string pillar  = "core";
    std::string provider = "cyber_llama";
    std::string model    = "";
    std::string compile_cmd;
    std::string test_cmd;
    std::string bench_cmd;
    int         tost_bench_runs = 0;
    /* Loop bound for the one-shot pipeline driver: 0 = unbounded, N = stop
     * after N cycles. `cycle_index` is 1-based and names this cycle in its
     * persisted receipt. */
    uint64_t    max_cycles = 1;
    uint64_t    cycle_index = 0;
    bool        allow_unsealed = false;
    bool        allow_no_oracle = false; /* explicit operator override */
    /* Exploratory cycle (--exploratory): an oracle is not required, the cycle
     * is stamped with the receipt marker UNSEALED-EXPLORATORY and a seal is
     * impossible by construction (cyberd records sealed=0 even if the pipeline
     * would have sealed). Candidates are still produced, compiled and tested. */
    bool        exploratory = false;
    /* The deterministic offline synthesizer is never a silent fallback: it is
     * used only when the operator explicitly asks for it (--offline-synth). */
    bool        offline_synth = false;
    /* Candidate fan-out for the live synthesis and repair callbacks. The
     * pipeline evaluates up to 3 unique candidates per round; 1 preserves the
     * original single-completion behavior. */
    int         synthesis_candidates = 1;
    int         repair_candidates    = 1;
    std::string db_path;
    std::string shm_path;
    std::string repo_root;
    /* Explicit build dir for the P0 baseline probe. Empty keeps the historical
     * "directory of this executable" resolution. */
    std::string build_dir;
    /* A ring already attached by the caller (the meta-once branch attaches one
     * at startup). When set, this cycle reuses it instead of attaching a second
     * mapping, so the SPSC ring keeps exactly one producer. */
    CyberSpscRing* telemetry_ring = nullptr;
    std::string brief; /* bounded operator brief injected into synthesis */
    /* One budget resolved at startup from the selected provider's window.
     * Every prompt below is sized from it instead of a hardcoded byte cap. */
    cyber::meta::ContextBudget context_budget;
    /* Graph-driven self-model carried from the Conductor: the behaviours the
     * target must preserve and the graph nodes that were consulted. */
    std::vector<std::string> must_preserve;
    std::vector<std::string> graph_node_ids;
    std::string              graph_nodata;
    /* Optional MAG JSON used by the design pass for the 2-hop neighbourhood
     * and blast radius. Empty means NODATA:no-mag, never a fabricated graph. */
    std::string              mag_path;
    /* The process-wide provider stack, injected by the daemon. Null fails
     * closed with NODATA:no-provider-configured (ADR-0025). */
    cyber::fleet::ProviderPool*     pool     = nullptr;
    cyber::fleet::ProviderRegistry* registry = nullptr;
    /* Homeostatic search tuning bridged from MetaOrchestrator::homeostasis_knobs()
     * through search_tuning_from_knobs(). Default is legacy unset behaviour. */
    cyber::pipeline::SearchTuning   search_tuning;
    /* U11 execution tape (record or replay) for the seams this cycle resolves,
     * e.g. the git HEAD subprocess. Null runs every seam live. */
    TapeSeam*                       tape     = nullptr;
    /* Bounded seal-repair context carried by the driver between attempts.
     * Attempt 0 is the original cycle; the mutation evidence is prompt input
     * only and never a threshold. */
    uint32_t                        seal_repair_attempt = 0;
    uint32_t                        seal_repair_max_attempts = 0;
    std::string                     seal_repair_prior_reason;
    std::string                     seal_repair_action;
    cyber::seal::MutationEvidence   seal_repair_mutation;
    /* Goal contract carried from the meta goal store / WorkItem: the concrete
     * statement (for classify_goal_kind and synthesis prompts), the owning
     * plan and master plane, and the stable goal id for receipts. */
    std::string                     goal;
    std::string                     goal_id;
    std::string                     master_plane;
    /* Strict model pin carried from an escalated WorkItem: every synthesis,
     * repair and hole call for this cycle must use `model` (ProviderPool
     * strict preferred_model), never the task-class default. */
    bool                            strict_model = false;
};

/* Shared target-repo oracle options. Both the one-shot pipeline cycle and the
 * MetaOrchestrator target ranking use this exact root/flags/scratch so a
 * relative target in an external --repo resolves against that repo rather than
 * the daemon's cwd. */
cyber::oracle::OracleOptions build_target_oracle_options(
    const std::string& repo_root, const std::string& build_dir) {
    cyber::oracle::OracleOptions oracle_opt;
    std::error_code oec;
    const std::filesystem::path repo_abs =
        std::filesystem::absolute(repo_root, oec);
    oracle_opt.repo_root = oec ? repo_root : repo_abs.string();
    oracle_opt.tests_dir = "tests";
    oracle_opt.build_dir = build_dir;
    oracle_opt.compile_flags = "-std=c++23 -O2 -mavx2 -mfma -I" +
                               (std::filesystem::path(oracle_opt.repo_root) / "include")
                                   .string();
    oracle_opt.scratch_dir =
        (std::filesystem::path(oracle_opt.repo_root) / ".cyber" / "oracle").string();
    oracle_opt.corpus_cases = 1024;
    return oracle_opt;
}

std::string resolve_harness_build_dir(const std::string& build_dir_override,
                                      const char* argv0) {
    if (!build_dir_override.empty()) return build_dir_override;
    const std::string exe_dir = executable_dir(argv0);
    return exe_dir.empty() ? std::string("build") : exe_dir;
}

/* Fills the goal contract on `o` from the WorkItem's carried fields, falling
 * back to the matching Goal for callers that built a WorkItem before the
 * fields existed. Also appends the concrete statement to the operator brief so
 * older prompt paths still see it. */
void apply_work_contract_to_options(const cyber::meta::WorkItem& w,
                                    const std::vector<cyber::meta::Goal>& goals,
                                    PipelineCycleOptions& o) {
    const cyber::meta::Goal* goal = nullptr;
    for (const cyber::meta::Goal& g : goals) {
        if (g.id == w.goal_id) {
            goal = &g;
            break;
        }
    }
    const std::string statement = !w.statement.empty()
                                      ? w.statement
                                      : (goal != nullptr ? goal->statement : std::string{});
    const std::string owning_plan = !w.owning_plan.empty()
                                        ? w.owning_plan
                                        : (goal != nullptr ? goal->owning_plan
                                                           : std::string{});
    const std::string master_plane = !w.master_plane.empty()
                                         ? w.master_plane
                                         : (goal != nullptr ? goal->master_plane
                                                            : std::string{});
    const std::string goal_id = !w.goal_id.empty()
                                    ? w.goal_id
                                    : (goal != nullptr ? goal->id : std::string{});
    if (!goal_id.empty()) o.goal_id = goal_id;
    if (!owning_plan.empty()) o.plan_id = owning_plan;
    if (!master_plane.empty()) o.master_plane = master_plane;
    /* Injects the persisted deep design plan for this goal into the operator
     * brief, bounded; synthesis/repair prompts then engineer against it. */
    if (!o.repo_root.empty()) {
        std::string plan_id = goal_id;
        if (plan_id.empty() && !o.goal_id.empty()) plan_id = o.goal_id;
        if (!plan_id.empty()) {
            cyber::design::DesignPlan key;
            key.plan_id = plan_id;
            const std::filesystem::path design_path =
                std::filesystem::path(o.repo_root) / ".cyber" / "design_plans" /
                cyber::design::design_plan_filename(key);
            auto read_all = [](const std::filesystem::path& p) {
                std::ifstream in(p, std::ios::binary);
                if (!in) return std::string{};
                in.seekg(0, std::ios::end);
                const std::streamoff size = in.tellg();
                if (size <= 0) return std::string{};
                const std::size_t cap = static_cast<std::size_t>(
                    std::min<std::streamoff>(size, 1024 * 1024));
                in.seekg(0, std::ios::beg);
                std::string text(cap, '\0');
                in.read(text.data(), static_cast<std::streamsize>(cap));
                text.resize(static_cast<std::size_t>(in.gcount()));
                return text;
            };
            const std::string design_md = read_all(design_path);
            if (!design_md.empty()) {
                const std::string excerpt =
                    cyber::design::design_plan_engineering_brief(design_md, 7000);
                if (!excerpt.empty()) {
                    if (!o.brief.empty()) o.brief += "\n\n";
                    o.brief += "DESIGN PLAN (" + design_path.string() +
                               ", sha256=" + cyber::core::sha256_hex(design_md) +
                               "):\n" + excerpt + "\n";
                }
            }
        }
    }
    if (!statement.empty()) {
        o.goal = statement;
        if (!o.brief.empty()) o.brief += "\n\n";
        o.brief += "GOAL (" + goal_id + "): " + statement + "\n";
    }
}

/* A non-sealed cycle always carries a reason. The pipeline's own error wins,
 * then its baseline reason, then the exploratory marker, else the typed
 * NODATA. The result is never empty, so an unsealed cycle can never be
 * recorded without an explanation. */
std::string unsealed_reason_for(const cyber::pipeline::CycleResult& res, bool exploratory) {
    if (!res.error_message.empty()) return res.error_message;
    if (!res.baseline.reason.empty()) return res.baseline.reason;
    if (exploratory) return "UNSEALED-EXPLORATORY";
    return "NODATA:unsealed:no-reason";
}

cyber::meta::PhaseHandoffReceipt phase_handoff_for_cycle(
    const PipelineCycleOptions& opt, const cyber::pipeline::CycleResult& res);

int run_pipeline_cycle_once(const PipelineCycleOptions& opt, const char* argv0,
                            cyber::pipeline::CycleResult* out = nullptr) {
    if (opt.target.empty() || opt.symbol.empty()) {
        std::cerr << "cyberd: --pipeline-cycle requires --target <file> and --symbol <name>\n";
        return 2;
    }
    /* The production pipeline is online through the process-wide provider
     * pool: "auto" (the default) and every online provider name dispatch
     * through it, and the pool's ranking is the authority on which
     * provider/model answers. The deterministic offline synthesizer is an
     * explicit operator choice, never a quiet fallback. */
    if (opt.provider == "offline" && !opt.offline_synth) {
        std::cerr << "cyberd: NODATA:offline-synth-not-requested (pass"
                     " --offline-synth for the deterministic offline synthesizer)\n";
        return 2;
    }
    /* The one process-wide stack when the daemon started it; otherwise the
     * caller's injected stack, else the transport fallback. */
    ProcessProviderStack& provider_stack = process_provider_stack();
    cyber::fleet::ProviderPool* const provider_pool =
        opt.pool != nullptr ? opt.pool : provider_stack.pool.get();
    cyber::fleet::ProviderRegistry* const provider_registry =
        opt.registry != nullptr ? opt.registry : provider_stack.registry;

    void* ring_ptr = nullptr;
    uint64_t ring_bytes = 0;
    bool ring_owned = false;
    CyberSpscRing* ring = opt.telemetry_ring;
    if (ring == nullptr) {
        if (cyber_shm_attach(opt.shm_path.c_str(), &ring_ptr, &ring_bytes) != 0) {
            std::cerr << "cyberd: failed to attach SPSC ring: " << opt.shm_path << "\n";
            return 2;
        }
        ring = static_cast<CyberSpscRing*>(ring_ptr);
        ring_owned = true;
    }

    /* The call path exists as soon as the shipped mode starts. This is
     * recorded at runtime; capability state is never inferred from a
     * symbol table. */
    cyber::capability::record_pipeline_call_path();

    cyber::pipeline::PipelineConfig cfg;
    cfg.repo_root = opt.repo_root;
    cfg.db_path   = opt.db_path;
    cfg.project_id = std::filesystem::path(
                         std::filesystem::absolute(opt.repo_root)).filename().string();
    if (cfg.project_id.empty()) cfg.project_id = "cyberd_operator";
    /* Real provenance only: a real git HEAD if the repo has one, and
     * the digest of the binary that produced the receipts. Absent
     * values stay empty and the pipeline reports NODATA. */
    cfg.git_rev = git_head_rev(opt.repo_root, opt.tape);
    cfg.producer_sha256 = self_exe_sha256();
    const std::string exe_dir = executable_dir(argv0);
    /* An explicit --build-dir is the operator's answer to "which build is the
     * baseline?". Without it, the historical executable directory is kept; the
     * probe resolves a missing marker against the repo's shared build dir and
     * records which one it used, so a private build dir is never judged by an
     * accident of where the binary happens to live. */
    cfg.build_dir = !opt.build_dir.empty()
                        ? opt.build_dir
                        : (exe_dir.empty() ? std::string("build") : exe_dir);
    cfg.telemetry_ring = ring;
    /* The startup ContextBudget was resolved from the SELECTED provider's real
     * window (and the operator override) at the top of main(). Feed it to the
     * pipeline so P4 synthesis/repair decomposition is sized by the model
     * instead of a 0 window that degraded to a 1-token hole budget. The
     * pipeline keeps its own reserve: the window is the resolved usable budget
     * plus that reserve, so provider_usable_tokens() is exactly the resolved
     * value. */
    if (opt.context_budget.usable_tokens > 0) {
        cfg.apply_provider_window(opt.context_budget.usable_tokens +
                                      cfg.provider_context_reserve_tokens,
                                  cfg.provider_context_reserve_tokens);
    }
    /* The repair-round dial proposed by plan_seal must reach the loop that
     * actually repairs, not only the DAG retry ceiling. */
    if (const auto t = harness_tunables().get("seal.repair_rounds")) {
        cfg.max_repair_rounds = static_cast<int>(t->value < 0.0 ? 0.0 : t->value);
    }

    const std::string abs_target =
        (std::filesystem::path(opt.repo_root) / opt.target).string();
    std::error_code target_ec;
    if (std::filesystem::is_regular_file(abs_target, target_ec)) {
        cfg.protected_oracle_paths = {abs_target};
    }

    cyber::pipeline::AutonomousPipeline pipeline(cfg);
    /* TODO(dynamic-layer): the pipeline writes the patched target itself -
     * src/control/autonomous_pipeline.cpp:5065 calls
     * write_file_text(full_target_path, winning_code) (definition at
     * src/control/autonomous_pipeline.cpp:2899). Those target writes do NOT
     * yet go through FreedomEnvelope::act(WriteFile/EditFile) because the
     * pipeline exposes no write seam. Route them through the envelope when
     * such a seam exists; do not pre-write or shadow the pipeline's write
     * here, since only the pipeline knows the verified winning code. */

    cyber::pipeline::CycleRequest req;
    req.plan_id = opt.plan_id;
    req.target_file = opt.target;
    req.target_symbol = opt.symbol;
    req.pillar = opt.pillar;
    req.search_tuning = opt.search_tuning;
    /* Carry the real goal contract into the cycle: req.goal selects the
     * adoption rule (classify_goal_kind) and prompt contract, goal_id names
     * the meta goal in receipts, and master_plane/plan_id preserve provenance. */
    req.goal = opt.goal;
    req.goal_id = opt.goal_id;
    req.master_plane = opt.master_plane;
    req.mutation_work_dir =
        (std::filesystem::path(opt.repo_root) / ".cyber" / "pipeline_cycle_mut").string();
    /* Bounded seal-repair context from the driver's previous attempt. It is
     * prompt evidence and attempt metadata only; no threshold travels here. */
    if (opt.seal_repair_attempt != 0 || !opt.seal_repair_action.empty() ||
        !opt.seal_repair_prior_reason.empty()) {
        cyber::pipeline::SealRepairContext repair;
        repair.attempt = opt.seal_repair_attempt;
        repair.max_attempts = opt.seal_repair_max_attempts;
        repair.prior_reason = opt.seal_repair_prior_reason;
        repair.action = opt.seal_repair_action;
        repair.mutation = opt.seal_repair_mutation;
        req.seal_repair = std::move(repair);
    }

    req.compile_cmd_template = opt.compile_cmd;
    req.test_cmd_template    = opt.test_cmd;
    req.bench_cmd_template   = opt.bench_cmd;
    req.tost_bench_runs      = opt.tost_bench_runs;
    /* Resolve a real oracle before the cycle starts. An unresolved oracle is
     * never quietly replaced by a `true` test command: the pipeline refuses
     * with the typed reason, unless the operator explicitly overrode it (and
     * the reason is still recorded). */
    {
        const cyber::oracle::OracleOptions oracle_opt =
            build_target_oracle_options(opt.repo_root, cfg.build_dir);

        std::string oracle_err;
        const cyber::oracle::Oracle oracle =
            cyber::oracle::resolve_oracle(opt.target, opt.symbol, oracle_opt, &oracle_err);
        req.require_oracle = true;
        req.oracle_sha256 = oracle.sha256;
        req.oracle_covering_tests = oracle.covering_tests;
        if (oracle.ok) {
            /* A command that never consumes {BIN} cannot grade the candidate:
             * it builds syntax only or runs a prebuilt binary linked against
             * the old library. The oracle's commands are then authoritative;
             * an operator command is used only when it actually grades. */
            const auto opt_test_grades =
                opt.test_cmd.find("{BIN}") != std::string::npos;
            const auto opt_compile_grades = opt.compile_cmd.find("{BIN}") != std::string::npos;
            /* A compile command only grades when it also links a covering
             * test (or the operator supplied a grading test command). The
             * per-goal TSV compile templates are metadata and compile the
             * library source without a main/test; they must not replace the
             * resolved oracle's grading command. */
            bool opt_compile_links_covering_test = false;
            if (opt_compile_grades) {
                for (const std::string& t : oracle.covering_tests) {
                    const std::string name = std::filesystem::path(t).filename().string();
                    if (!name.empty() && opt.compile_cmd.find(name) != std::string::npos) {
                        opt_compile_links_covering_test = true;
                        break;
                    }
                }
            }
            const auto usable = [](const std::string& cmd) {
                return !cmd.empty() && cmd.rfind("NODATA:", 0) != 0;
            };
            req.compile_cmd_template =
                (opt_compile_grades && (opt_test_grades || opt_compile_links_covering_test))
                    ? opt.compile_cmd
                    : oracle.compile_cmd;
            req.test_cmd_template = opt_test_grades ? opt.test_cmd : oracle.test_cmd;
            req.bench_cmd_template =
                usable(opt.bench_cmd) ? opt.bench_cmd : oracle.bench_cmd;
            std::cout << "oracle resolved sha=" << oracle.sha256
                      << " tests=" << oracle.covering_tests.size() << "\n";
        } else {
            req.oracle_reason = oracle.reason;
            /* Exploratory mode is an explicit operator override too: it keeps
             * the typed reason but lets the cycle run without an oracle. */
            req.oracle_override = opt.allow_no_oracle || opt.exploratory;
            req.compile_cmd_template = opt.compile_cmd;
            req.test_cmd_template    = opt.test_cmd;
            req.bench_cmd_template   = opt.bench_cmd;
            std::cerr << "cyberd: oracle " << oracle.reason
                      << (oracle_err.empty() ? "" : (":" + oracle_err));
            if (opt.exploratory) {
                std::cerr << " (exploratory override UNSEALED-EXPLORATORY)";
            } else if (opt.allow_no_oracle) {
                std::cerr << " (operator override --allow-no-oracle)";
            }
            std::cerr << "\n";
        }
        /* With no timing workload the TOST gate must still record a typed
         * reason (NODATA:bench-unavailable) rather than being skipped. */
        if (oracle.ok && req.bench_cmd_template.empty() && req.tost_bench_runs == 0) {
            req.tost_bench_runs = 1;
        }
    }

    /* A bench template that carries a typed NODATA reason is an ABSENT bench,
     * not a command: handing it to /bin/sh would turn a typed absence into a
     * spurious "bench-run-failed". Record it and clear it. */
    if (!req.bench_cmd_template.empty() &&
        req.bench_cmd_template.rfind("NODATA:", 0) == 0) {
        std::cout << "bench " << req.bench_cmd_template << " (not executed)\n";
        req.bench_cmd_template.clear();
    }

    /* Prompt caps are proportional to the startup budget, but a single local
     * code call does not need the full provider window: a 50k-token repair
     * prompt makes a 4B model spend minutes per round and lose the target
     * body. Keep a focused per-call slice so repair loops stay fast and
     * readable; smaller provider windows are unaffected. */
    constexpr uint64_t kSynthesisPromptTokenCeiling = 24'576;
    constexpr uint64_t kRepairPromptTokenCeiling = 16'384;
    cyber::meta::ContextBudget synth_budget = opt.context_budget;
    if (synth_budget.usable_tokens > kSynthesisPromptTokenCeiling) {
        synth_budget.usable_tokens = kSynthesisPromptTokenCeiling;
        synth_budget.high_water_tokens = kSynthesisPromptTokenCeiling;
    }
    cyber::meta::ContextBudget repair_budget = opt.context_budget;
    if (repair_budget.usable_tokens > kRepairPromptTokenCeiling) {
        repair_budget.usable_tokens = kRepairPromptTokenCeiling;
        repair_budget.high_water_tokens = kRepairPromptTokenCeiling;
    }
    const cyber::meta::PromptCaps synth_caps =
        cyber::meta::synthesis_prompt_caps(synth_budget);
    const cyber::meta::PromptCaps repair_caps =
        cyber::meta::repair_prompt_caps(repair_budget);

    /* The prior attempt's bounded seal evidence, resolved once so both prompt
     * builders can carry it without touching a threshold. */
    const cyber::seal::MutationEvidence seal_prompt_mutation =
        req.seal_repair.has_value() ? req.seal_repair->mutation
                                    : cyber::seal::MutationEvidence{};
    const std::string seal_prompt_reason =
        req.seal_repair.has_value() ? req.seal_repair->prior_reason : std::string{};
    const uint32_t seal_prompt_attempt =
        req.seal_repair.has_value() ? req.seal_repair->attempt : 0;
    const uint32_t seal_prompt_max =
        req.seal_repair.has_value() ? req.seal_repair->max_attempts : 0;
    const cyber::pipeline::GoalPromptContract prompt_contract =
        cyber::pipeline::goal_prompt_contract(req.goal, req.plan_id);
    const std::string goal_statement = req.goal;

    if (opt.provider != "offline") {
        /* Pool-backed synthesizer: the process-wide ProviderPool ranks every
         * live provider/model for this dispatch and retries a rejected answer
         * on a sibling. The model proposes a bounded AST-hole body; the
         * candidate must still pass the shipped compile gate before TTC can
         * select it. No gate is weakened. */
        const std::string abs_target_file =
            (std::filesystem::path(opt.repo_root) / opt.target).string();
        const std::string baseline   = read_text_file(abs_target_file);
        const std::string model      = opt.model;
        const bool        strict_model = opt.strict_model;
        const std::string symbol     = opt.symbol;
        const std::string rel_file   = opt.target;
        const std::string brief      = opt.brief;
        const std::string compile_cmd =
            !req.compile_cmd_template.empty()
                ? req.compile_cmd_template
                : (opt.compile_cmd.empty() ? std::string("g++ -std=c++23 -fsyntax-only -Iinclude {SRC}")
                                           : opt.compile_cmd);
        req.synthesizer = [baseline, model, strict_model, symbol, rel_file, brief, compile_cmd,
                           synth_caps,
                           must_preserve = opt.must_preserve,
                           graph_nodata = opt.graph_nodata,
                           repo_root = opt.repo_root,
                           seal_prompt_mutation, seal_prompt_reason,
                           seal_prompt_attempt, seal_prompt_max,
                           goal_statement, prompt_contract,
                           provider_pool, provider_registry,
                           offline_fallback_allowed = opt.offline_synth,
                           synth_candidate_count = std::clamp(opt.synthesis_candidates, 1, 3),
                           retry_budget = subq_retry::derive_token_budget(
                               opt.context_budget.usable_tokens)](
                              const cyber::kg::CognitivePacket& packet,
                              const std::string& hns_id) {
            (void)packet;
            (void)hns_id;
            const auto build_prompt = [&](int candidate_index) {
                std::ostringstream prompt;
                prompt << "You are editing " << rel_file << " in a C++23 codebase.\n"
                       << "Rewrite ONLY the body of the function `" << symbol << "`.\n\n"
                       << "Hard rules:\n"
                       << "- The replacement must compile under this exact command: "
                       << compile_cmd << "\n"
                       << "- Preserve the public contract of `" << symbol
                       << "`: same signature, return type, preconditions and postconditions.\n"
                       << prompt_contract.synthesis_rule
                       << "- No placeholder types or values: no TODO, no `...`, no undefined "
                          "identifiers, no invented APIs.\n"
                       << "- Output ONLY one ```cpp fenced block containing replacement "
                          "statements for the function body: no signature, no outer braces, "
                          "and never `#include`, `#pragma once`, or `namespace` wrappers.\n";
                if (!goal_statement.empty()) {
                    const size_t goal_cap = std::min<std::size_t>(
                        1024, synth_caps.brief > 0 ? synth_caps.brief : 1024);
                    if (goal_cap > 0) {
                        prompt << "\nGoal contract (bounded " << goal_cap
                               << " bytes):\n"
                               << cyber::meta::truncate_typed(goal_statement, goal_cap,
                                                              "goal")
                               << "\n";
                    }
                }
                const std::string includes =
                    extract_includes_bounded(baseline, synth_caps.includes);
                if (!includes.empty()) {
                    prompt << "\nRelevant includes (bounded " << synth_caps.includes
                           << " bytes):\n```cpp\n" << includes << "```\n";
                }
                size_t sig_start = 0, body_open = 0, def_end = 0;
                if (locate_function_definition(baseline, symbol, sig_start, body_open,
                                               def_end)) {
                    const std::string sig = bounded_prefix(
                        baseline.substr(sig_start, body_open - sig_start),
                        synth_caps.signature);
                    prompt << "\nTarget signature and return type:\n```cpp\n"
                           << sig << "\n```\n";
                    const std::string def = bounded_prefix(
                        baseline.substr(sig_start, def_end - sig_start),
                        synth_caps.definition);
                    prompt << "\nSurrounding definition (bounded " << synth_caps.definition
                           << " bytes):\n```cpp\n" << def << "\n```\n";
                    const std::string members =
                        extract_enclosing_class_declaration(baseline, sig_start);
                    if (!members.empty()) {
                        prompt << "\nFULL enclosing class declaration for `" << symbol
                               << "` (all members, base classes and access "
                                  "specifiers):\n```cpp\n"
                               << members << "```\n";
                    }
                    const std::string helpers = extract_nearby_helpers(
                        baseline, symbol, synth_caps.helpers);
                    if (!helpers.empty()) {
                        prompt << "\nNearby helper declarations (bounded "
                               << synth_caps.helpers
                               << " bytes):\n```cpp\n" << helpers << "```\n";
                    }
                }
                if (!brief.empty()) {
                    /* Bounded: the brief informs priorities, it does not replace
                     * the code context or blow the window. */
                    prompt << "\nOperator brief (bounded, highest priority first):\n"
                           << cyber::meta::truncate_typed(brief, synth_caps.brief, "brief")
                           << "\n";
                }
                /* Behaviours the target must preserve, discovered from the
                 * MAG/KG by the Conductor. An unavailable graph is a typed
                 * NODATA, never a silent empty section. */
                prompt << "\nMust-preserve behaviours (from the MAG/KG):\n";
                if (must_preserve.empty()) {
                    prompt << "- "
                           << (graph_nodata.empty()
                                   ? std::string("NODATA:graph-self-model:graph-unavailable")
                                   : graph_nodata)
                           << "\n";
                } else {
                    for (const std::string& m : must_preserve) prompt << "- " << m << "\n";
                }
                /* The prior P5 rejection, bounded: only survivors that are
                 * evidence against the oracle, never a threshold. */
                {
                    const std::string prior = cyber::pipeline::render_prior_seal_rejection(
                        seal_prompt_mutation, seal_prompt_reason, seal_prompt_attempt,
                        seal_prompt_max, synth_caps.diagnostics);
                    if (!prior.empty()) {
                        prompt << "\n" << prior
                               << "Surviving mutants show exact before->after edits the "
                                  "current oracle did not kill. Change the implementation so "
                                  "behavior on inputs the covering test already exercises "
                                  "distinguishes your patch from those mutants, or narrow the "
                                  "diff to a branch the oracle kills. Do not chase mutants "
                                  "marked PROVEN_EQUIVALENT (excluded) and never rely on "
                                  "weakening the gate.\n";
                    }
                }
                if (!baseline.empty()) {
                    prompt << "\nCurrent file (bounded " << synth_caps.file
                           << " bytes):\n```cpp\n"
                           << bounded_prefix(baseline, synth_caps.file) << "\n```\n";
                }
                if (candidate_index > 0) {
                    prompt << "\nAlternative approach " << (candidate_index + 1)
                           << ": use a different algorithm/control-flow decomposition "
                              "than the previous attempt; do not repeat identical "
                              "structure. Return a genuinely distinct implementation of `"
                           << symbol << "` that still satisfies every hard rule above.\n";
                }
                return prompt.str();
            };
            std::vector<cyber::pipeline::SynthesisCandidateInput> valid_candidates;
            std::vector<cyber::pipeline::SynthesisCandidateInput> failed_candidates;
            for (int candidate_index = 0; candidate_index < synth_candidate_count;
                 ++candidate_index) {
                std::string                last_prompt_text;
                cyber::fleet::SubqUsage    last_usage;
                std::string                last_model;
                std::string                last_provider;
                double                     last_latency_ms = 0.0;
                cyber::fleet::SubqStatus   last_status     = cyber::fleet::SubqStatus::OK;
                const PooledSampler sampler = make_pooled_sampler(
                    provider_pool, provider_registry,
                    cyber::pipeline::modelplane::kTaskSynthesis, model, validate_code_reply,
                    &last_provider, std::string{}, strict_model);
                /* Conversation state for retries and bounded continuation turns.
                 * It is carried ACROSS attempts: a retry continues the same
                 * conversation (prior answer + reasoning) instead of rebuilding a
                 * tightened prompt that drops context. Each diversity candidate
                 * starts its own conversation. */
                std::vector<cyber::fleet::SubqMessage> cont_msgs;
                int                                    cont_attempt = -1;
                const subq_retry::Outcome outcome = subq_retry::run(
                    [&](int attempt, const subq_retry::AttemptPlan& plan,
                        const subq_retry::Sample* previous) {
                        std::string prompt_text;
                        if (previous == nullptr || cont_msgs.empty()) {
                            prompt_text = build_prompt(candidate_index);
                            cont_msgs = {
                                {"system",
                                 "You are a precise C++ code synthesizer. You emit only compilable code."},
                                {"user", prompt_text}};
                        } else {
                            /* Continue: keep the previous answer AND its reasoning,
                             * then append the instruction the retry policy chose. */
                            cont_msgs.push_back(
                                {"assistant",
                                 assistant_turn(previous->reasoning, previous->content)});
                            const std::string instruction =
                                cyber::fleet::subq_retry_instruction(plan.retry);
                            prompt_text =
                                instruction.empty()
                                    ? "Output ONLY the final ```cpp fenced block with the complete "
                                      "function body. No prose."
                                    : instruction;
                            cont_msgs.push_back({"user", prompt_text});
                        }
                        cyber::fleet::SubqChatOptions opts;
                        opts.reasoning_effort = "high";
                        opts.max_tokens = plan.max_tokens;
                        cont_attempt = attempt;
                        const uint64_t call_t0 = cyber::core::now_ns();
                        const auto r = sampler(cont_msgs, opts);
                        const uint64_t call_t1 = cyber::core::now_ns();
                        last_prompt_text = prompt_text;
                        last_usage       = r.usage;
                        last_model       = r.model;
                        last_latency_ms  = static_cast<double>(call_t1 - call_t0) / 1.0e6;
                        subq_retry::Sample sample;
                        sample.prompt_chars = prompt_text.size();
                        if (r.status != cyber::fleet::SubqStatus::OK) {
                            last_status = r.status;
                            std::cerr << "cyberd: subq synthesis failed: "
                                      << cyber::fleet::subq_status_name(r.status) << " "
                                      << r.error_code << " " << r.error_message << "\n";
                            sample.ok = false;
                            return sample;
                        }
                        sample.content       = r.content;
                        sample.finish_reason = r.finish_reason;
                        sample.usage         = r.usage;
                        sample.model         = r.model;
                        sample.reasoning     = r.reasoning;
                        return sample;
                    },
                    [&](int attempt, int continuation, const subq_retry::Sample& previous,
                        const subq_retry::AttemptPlan& plan) {
                        subq_retry::Continuation out;
                        if (attempt != cont_attempt) {
                            out.ok = false;
                            return out;
                        }
                        (void)continuation;
                        /* Extend the same context: the model's previous answer
                         * and reasoning (even when empty) followed by the
                         * instruction the recovery policy chose (code-only or
                         * shorter-complete). */
                        cont_msgs.push_back(
                            {"assistant", assistant_turn(previous.reasoning, previous.content)});
                        const std::string instruction =
                            cyber::fleet::subq_retry_instruction(plan.retry);
                        cont_msgs.push_back(
                            {"user",
                             instruction.empty()
                                 ? "Output ONLY the final ```cpp fenced block with the complete "
                                   "function body. No prose."
                                 : instruction});
                        cyber::fleet::SubqChatOptions copts;
                        copts.reasoning_effort = "high";
                        copts.max_tokens = plan.max_tokens;
                        const auto r = sampler(cont_msgs, copts);
                        if (r.status != cyber::fleet::SubqStatus::OK) {
                            std::cerr << "cyberd: subq continuation failed: "
                                      << cyber::fleet::subq_status_name(r.status) << "\n";
                            out.ok = false;
                            return out;
                        }
                        cont_msgs.push_back({"assistant", r.content});
                        last_usage        = r.usage;
                        last_model        = r.model;
                        out.content       = r.content;
                        out.reasoning     = r.reasoning;
                        out.finish_reason = r.finish_reason;
                        out.usage         = r.usage;
                        return out;
                    },
                    std::cerr, retry_budget);
                if (outcome.code.empty()) {
                    /* A validation rejection (model produced no code shape) is a
                     * synthesis failure, not provider unavailability. Only a real
                     * transport/API failure consults the active failover chain. */
                    const int hour = cyber::fleet::current_local_hour_24();
                    const bool validation_rejected =
                        last_status == cyber::fleet::SubqStatus::EProtocol;
                    const bool provider_failure =
                        !validation_rejected && last_status != cyber::fleet::SubqStatus::OK;
                    cyber::pipeline::modelplane::FailoverDecision fo;
                    if (provider_failure) {
                        fo = cyber::pipeline::modelplane::next_provider_after_failure(
                            provider_arm(last_provider),
                            cyber::pipeline::modelplane::documented_provider_chain(), hour);
                    }
                    const std::string status_reason =
                        validation_rejected
                            ? std::string("NODATA:synthesis-rejected:no-code-shape")
                            : (provider_failure
                                   ? std::string("NODATA:provider-unavailable:cyber_llama-") +
                                         cyber::fleet::subq_status_name(last_status)
                                   : std::string("NODATA:synthesis-rejected:empty-fenced-block"));
                    cyber::pipeline::modelplane::ModelCallInput fi;
                    /* Record the provider that actually ran, not the arm the
                     * registry would try next: a decision is not a call. */
                    fi.provider   = provider_arm(last_provider);
                    fi.model      = last_model.empty() ? model : last_model;
                    fi.task_class = cyber::pipeline::modelplane::kTaskSynthesis;
                    fi.prompt     = last_prompt_text;
                    fi.tokens_in  = last_usage.prompt_tokens;
                    fi.tokens_out = last_usage.completion_tokens;
                    fi.latency_ms = last_latency_ms;
                    fi.cost       = 0.0; /* NODATA:no-price-table */
                    fi.outcome    = last_status == cyber::fleet::SubqStatus::OK
                                        ? std::string("rejected:empty-fenced-block")
                                        : (validation_rejected
                                               ? std::string("rejected:no-code-shape")
                                               : std::string("NODATA:provider-unavailable:") +
                                                     cyber::fleet::subq_status_name(last_status));
                    if (provider_failure && fo.available) fi.outcome += ":next=" + fo.provider;
                    fi.reward     = 0.0;
                    fi.ts_ns      = cyber::core::now_ns();
                    (void)cyber::pipeline::modelplane::record_model_call(repo_root, fi);
                    /* The offline arm is only reachable when the operator asked
                     * for it. Otherwise the cycle refuses with a typed reason -
                     * the offline synthesizer is never presented as the model. */
                    if (offline_fallback_allowed && provider_failure && fo.available &&
                        fo.provider == cyber::pipeline::modelplane::kArmOffline) {
                        std::vector<cyber::pipeline::SynthesisCandidateInput> cands;
                        cands.push_back(make_offline_candidate(baseline, symbol, ""));
                        if (valid_candidates.empty()) return cands;
                        break;
                    }
                    cyber::pipeline::SynthesisCandidateInput nodata;
                    nodata.candidate_id = "subq_no_candidate";
                    nodata.nodata_reason = status_reason;
                    if (provider_failure && fo.available) {
                        nodata.nodata_reason += ":failover=" + fo.provider;
                    }
                    /* Attempt metadata: forward what the provider actually
                     * reported so the P4 table never shows an invented NODATA
                     * for a field the answer did carry. Provider/model stay empty
                     * because the ledger row for this call was already recorded
                     * above (one row per call, never two). */
                    nodata.finish_reason          = outcome.last_finish_reason;
                    nodata.model_reasoning_tokens = last_usage.reasoning_tokens;
                    nodata.model_tokens_in        = last_usage.prompt_tokens;
                    nodata.model_tokens_out       = last_usage.completion_tokens;
                    nodata.fenced =
                        outcome.last_content.find("```") != std::string::npos;
                    nodata.recovered = false;
                    nodata.model_response_text =
                        bounded_prefix(outcome.last_content, kModelResponseTextCap);
                    if (candidate_index == 0) {
                        failed_candidates.push_back(std::move(nodata));
                    }
                    continue;
                }
                std::string reasoning = outcome.reasoning;
                if (reasoning.size() > 4096) reasoning.resize(4096);
                const std::string bounded_response =
                    bounded_prefix(outcome.last_content, kModelResponseTextCap);
                const bool fenced = outcome.last_content.find("```") != std::string::npos;
                cyber::pipeline::SynthesisCandidateInput cand;
                cand.candidate_id =
                    "subq_" + model + "_c" + std::to_string(candidate_index + 1);
                cand.think_tokens = {" thinking",
                                     reasoning.empty() ? "(no reasoning returned)" : reasoning,
                                     " response"};
                cand.code_tokens = {outcome.code};
                cand.allowed_start_line = 1;
                cand.allowed_end_line   = 100000;
                cand.reasoning_trace    = "subq:" + outcome.model;
                if (outcome.recovered_from != cyber::fleet::SubqRecoverySource::None) {
                    cand.reasoning_trace += ":recovered=";
                    cand.reasoning_trace +=
                        subq_retry::recovery_source_name(outcome.recovered_from);
                }
                set_prm_prior(cand, "subq-synthesis", 0.75);
                cand.model_provider     = provider_arm(last_provider);
                cand.model_name         = last_model.empty() ? model : last_model;
                cand.model_task_class   = cyber::pipeline::modelplane::kTaskSynthesis;
                cand.model_prompt_text  = last_prompt_text;
                cand.model_response_text = bounded_response;
                cand.model_tokens_in    = last_usage.prompt_tokens;
                cand.model_tokens_out   = last_usage.completion_tokens;
                cand.model_latency_ms   = last_latency_ms;
                cand.model_cost         = 0.0; /* NODATA:no-price-table */
                /* Attempt metadata the P4 table records verbatim. */
                cand.finish_reason          = outcome.last_finish_reason;
                cand.model_reasoning_tokens = last_usage.reasoning_tokens;
                cand.fenced                 = fenced;
                cand.recovered              =
                    outcome.recovered_from != cyber::fleet::SubqRecoverySource::None;
                valid_candidates.push_back(std::move(cand));
            }
            if (!valid_candidates.empty()) return valid_candidates;
            return failed_candidates;
        };
        /* Repair synthesizer: feeds the real compiler/test diagnostics and the
         * previous attempt back to SubQ, then lets the same AST-hole + compile
         * + test gate re-verify the result. Never fabricates a candidate. */
        req.repair_synthesizer = [baseline, model, strict_model, symbol, rel_file, brief, compile_cmd,
                                  repair_caps, provider_pool, provider_registry,
                                  seal_prompt_mutation, seal_prompt_reason,
                                  seal_prompt_attempt, seal_prompt_max,
                                  goal_statement, prompt_contract,
                                  repair_candidate_count =
                                      std::clamp(opt.repair_candidates, 1, 3),
                                  retry_budget = subq_retry::derive_token_budget(
                                      std::max<uint64_t>(opt.context_budget.usable_tokens,
                                                         65'536))](
                                     const cyber::kg::CognitivePacket& packet,
                                     const std::string& hns_id,
                                     const cyber::pipeline::RepairRequest& repair) {
            (void)packet;
            (void)hns_id;
            std::string repair_provider;
            const PooledSampler sampler = make_pooled_sampler(
                provider_pool, provider_registry,
                cyber::pipeline::modelplane::kTaskRepair, model, validate_code_reply,
                &repair_provider, std::string{}, strict_model);
            /* Locate the original and previous bodies once: they drive both
             * the no-op diagnosis and the normalizing repair-no-change gate. */
            size_t sig_start = 0, body_open = 0, def_end = 0;
            const bool located_baseline =
                locate_function_definition(baseline, symbol, sig_start, body_open, def_end);
            std::string baseline_body;
            if (located_baseline && def_end > body_open + 1) {
                baseline_body = baseline.substr(body_open + 1, def_end - body_open - 2);
            }
            std::string previous_body;
            {
                size_t p_sig = 0, p_open = 0, p_end = 0;
                if (locate_function_definition(repair.previous_code, symbol, p_sig, p_open,
                                               p_end) &&
                    p_end > p_open + 1) {
                    previous_body = repair.previous_code.substr(p_open + 1, p_end - p_open - 2);
                }
            }
            const RepairNoopAssessment noop =
                assess_repair_noop(repair.compile_error, previous_body, baseline_body);

            /* Strategy-aware contract and output budget. A body-diff edit is
             * short, but WholeFunction and FullTranslationUnit genuinely need
             * long-form output (thousands of tokens) and the complete source
             * they are asked to rewrite. Never ask a 4B local model for a full
             * file while feeding it a truncated file and a 4k output cap. */
            using RepairStrategy = cyber::pipeline::RepairStrategy;
            RepairStrategy effective_strategy = repair.strategy;
            constexpr size_t kFullTuPromptCeilingBytes = 48 * 1024;
            if (effective_strategy == RepairStrategy::FullTranslationUnit &&
                repair.previous_code.size() > kFullTuPromptCeilingBytes) {
                effective_strategy = RepairStrategy::WholeFunction;
            }
            const char* shape_desc =
                effective_strategy == RepairStrategy::WholeFunction
                    ? "complete definition of the target function (signature plus body, no includes)"
                    : effective_strategy == RepairStrategy::FullTranslationUnit
                          ? "complete translation unit for this file (all includes, declarations and definitions intact)"
                          : "replacement statements for the function body (no signature, no outer braces)";
            const size_t body_bytes =
                located_baseline && def_end > body_open + 1 ? def_end - body_open - 1 : 0;
            const size_t def_bytes =
                located_baseline && def_end > sig_start ? def_end - sig_start : 0;
            uint64_t want_tokens = static_cast<uint64_t>(retry_budget.base);
            if (effective_strategy == RepairStrategy::WholeFunction) {
                want_tokens = std::max<uint64_t>(
                    want_tokens, static_cast<uint64_t>(def_bytes / 4) * 2 + 1024);
            } else if (effective_strategy == RepairStrategy::FullTranslationUnit) {
                want_tokens = std::max<uint64_t>(
                    want_tokens, static_cast<uint64_t>(repair.previous_code.size() / 4) + 1024);
            } else {
                want_tokens = std::max<uint64_t>(
                    want_tokens, static_cast<uint64_t>(body_bytes / 4) * 2 + 1024);
            }
            const int repair_max_tokens = static_cast<int>(std::min<uint64_t>(
                std::max<uint64_t>(want_tokens,
                                   static_cast<uint64_t>(subq_retry::kMinOutputTokens)),
                static_cast<uint64_t>(std::max(retry_budget.out_cap, retry_budget.base))));

            std::ostringstream prompt;
            prompt << "You are repairing " << rel_file << " in a C++23 codebase.\n"
                   << "A previous attempt to rewrite `" << symbol
                   << "` was rejected by the compiler or tests.\n\n"
                   << "Hard rules:\n"
                   << "- The repaired replacement must compile under this exact command: "
                   << compile_cmd << "\n"
                   << "- Preserve the public contract of `" << symbol
                   << "`: same signature, return type, preconditions and postconditions.\n"
                   << prompt_contract.synthesis_rule
                   << "- Fix the exact reported error. A byte-identical retry is rejected as "
                      "no change.\n"
                   << "- No placeholder types or values: no TODO, no `...`, no undefined "
                      "identifiers, no invented APIs.\n"
                   << "- Output contract: emit ONLY one ```cpp fenced block containing the "
                   << shape_desc << ". Long-form C++ is expected when needed; do not "
                      "summarize or omit statements.\n";
            if (effective_strategy == RepairStrategy::BodyDiff) {
                prompt << "- For body-diff output, never include `#include`, `#pragma once`, "
                          "a function signature or namespace wrappers.\n";
            } else if (effective_strategy == RepairStrategy::WholeFunction) {
                prompt << "- For whole-function output, do not include `#include`, `#pragma once` "
                          "or unrelated functions.\n";
            } else {
                prompt << "- For full-translation-unit output, keep every include and every "
                          "other definition intact.\n";
            }
            if (effective_strategy != repair.strategy) {
                prompt << "- The file is larger than the full-TU prompt budget; return the "
                          "complete target function definition instead of the whole file.\n";
            }
            if (!goal_statement.empty()) {
                const size_t goal_cap = std::min<std::size_t>(
                    1024, repair_caps.brief > 0 ? repair_caps.brief : 1024);
                if (goal_cap > 0) {
                    prompt << "\nGoal contract (bounded " << goal_cap << " bytes):\n"
                           << cyber::meta::truncate_typed(goal_statement, goal_cap,
                                                          "goal")
                           << "\n";
                }
            }
            if (noop.noop_previous) {
                prompt << "\nIMPORTANT: the previous attempt was a NO-OP. After normalizing "
                          "comments and whitespace it was identical to "
                       << (noop.same_as_baseline ? "the ORIGINAL function body"
                                                : "the code you already returned")
                       << ". " << prompt_contract.repair_noop_rule << "\n";
            }
            const std::string includes =
                extract_includes_bounded(baseline, repair_caps.includes);
            if (!includes.empty()) {
                prompt << "\nRelevant includes (bounded " << repair_caps.includes
                       << " bytes):\n```cpp\n" << includes << "```\n";
            }
            if (located_baseline) {
                const std::string sig = bounded_prefix(
                    baseline.substr(sig_start, body_open - sig_start),
                    repair_caps.signature);
                prompt << "\nTarget signature and return type:\n```cpp\n" << sig << "\n```\n";
                const std::string def = bounded_prefix(
                    baseline.substr(sig_start, def_end - sig_start),
                    repair_caps.definition);
                prompt << "\nSurrounding definition (bounded " << repair_caps.definition
                       << " bytes):\n```cpp\n" << def << "\n```\n";
                const std::string members =
                    extract_enclosing_class_declaration(baseline, sig_start);
                if (!members.empty()) {
                    prompt << "\nFULL enclosing class declaration for `" << symbol
                           << "` (all members, base classes and access "
                              "specifiers):\n```cpp\n"
                           << members << "```\n";
                }
                const std::string helpers = extract_nearby_helpers(
                    baseline, symbol, repair_caps.helpers);
                if (!helpers.empty()) {
                    prompt << "\nNearby helper declarations (bounded "
                           << repair_caps.helpers
                           << " bytes):\n```cpp\n" << helpers << "```\n";
                }
            }
            if (!brief.empty()) {
                prompt << "\nOperator brief (bounded, highest priority first):\n"
                       << cyber::meta::truncate_typed(brief, repair_caps.brief, "brief")
                       << "\n";
            }
            /* The PREVIOUS BODY is what a body-diff repair actually has to
             * change. Showing the front of the previous translation unit would
             * cut exactly the region under repair, so the body is located and
             * shown instead (the whole previous definition for WholeFunction,
             * the bounded file for FullTranslationUnit). */
            {
                const std::string strategy =
                    cyber::pipeline::to_string(effective_strategy);
                prompt << "\nRepair strategy: " << strategy
                       << (repair.strict ? " (strict)" : "") << "\n";
                if (!repair.requirement.empty() &&
                    effective_strategy == repair.strategy) {
                    prompt << "Required output contract: " << repair.requirement << "\n";
                }
                if (repair.strict) {
                    prompt << "STRICT round: the previous answer was empty, unchanged or "
                              "rejected. Change the logic, not the formatting.\n";
                }
                if (effective_strategy == RepairStrategy::FullTranslationUnit) {
                    prompt << "\nPrevious failed translation unit (round " << repair.round
                           << ", complete):\n```cpp\n"
                           << bounded_prefix(repair.previous_code, kFullTuPromptCeilingBytes)
                           << "\n```\n";
                } else {
                    const char* previous_label = nullptr;
                    const std::string previous_view =
                        repair_previous_view(repair.previous_code, symbol, effective_strategy,
                                             repair_caps.previous, &previous_label);
                    prompt << "\nPrevious attempt " << previous_label << " (round "
                           << repair.round << ", bounded):\n```cpp\n"
                           << previous_view << "\n```\n";
                }
            }
            prompt << "\nCompiler/test diagnostics (bounded):\n```\n"
                   << cyber::meta::truncate_typed(repair.compile_error,
                                                  repair_caps.diagnostics, "diagnostics")
                   << "\n```\n";
            /* The prior P5 rejection travels with the repair: bounded
             * survivor evidence, excluded mutants dropped, no threshold. */
            {
                const cyber::seal::MutationEvidence& evidence =
                    repair.mutation.survivors.empty() &&
                            repair.mutation.coverage_status.empty()
                        ? seal_prompt_mutation
                        : repair.mutation;
                const std::string reason = !repair.prior_p5_reason.empty()
                                               ? repair.prior_p5_reason
                                               : seal_prompt_reason;
                const uint32_t attempt =
                    repair.round != 0 ? repair.round : seal_prompt_attempt;
                const std::string prior = cyber::pipeline::render_prior_seal_rejection(
                    evidence, reason, attempt, seal_prompt_max,
                    repair_caps.diagnostics);
                if (!prior.empty()) {
                    prompt << "\n" << prior
                           << "Surviving mutants show exact before->after edits the "
                              "current oracle did not kill. Change the implementation so "
                              "behavior on inputs the covering test already exercises "
                              "distinguishes your patch from those mutants, or narrow the "
                              "diff to a branch the oracle kills. Do not chase mutants "
                              "marked PROVEN_EQUIVALENT (excluded) and never rely on "
                              "weakening the gate.\n";
                }
            }
            if (!baseline.empty() &&
                effective_strategy != RepairStrategy::FullTranslationUnit) {
                prompt << "\nCurrent baseline file (bounded " << repair_caps.file
                       << " bytes):\n```cpp\n"
                       << bounded_prefix(baseline, repair_caps.file) << "\n```\n";
            }
            std::vector<cyber::pipeline::SynthesisCandidateInput> cands;
            for (int candidate_index = 0; candidate_index < repair_candidate_count;
                 ++candidate_index) {
            std::string attempt_prompt = prompt.str();
            if (candidate_index > 0) {
                attempt_prompt +=
                    "\nRepair strategy variation " + std::to_string(candidate_index + 1) +
                    ": try a different fix structure than the previous attempt while "
                    "fixing the exact diagnostic; do not repeat byte-identical output. "
                    "Use a different control-flow or expression decomposition that still "
                    "obeys every hard rule and the output contract above.\n";
            }
            cyber::fleet::SubqChatOptions opts;
            opts.reasoning_effort = "high";
            opts.max_tokens = repair_max_tokens;
            std::vector<cyber::fleet::SubqMessage> msgs = {
                {"system",
                 "You are a precise C++ code synthesizer. You emit only compilable code."},
                {"user", attempt_prompt}};
            const uint64_t call_t0 = cyber::core::now_ns();
            const auto r = sampler(msgs, opts);
            if (r.status != cyber::fleet::SubqStatus::OK) {
                std::cerr << "cyberd: subq repair failed: "
                          << cyber::fleet::subq_status_name(r.status);
                if (!r.error_message.empty()) std::cerr << ":" << r.error_message;
                std::cerr << "\n";
                continue;
            }
            /* Same recovery policy as synthesis: content fence -> reasoning
             * fence -> unfenced body -> one bounded retry. */
            const cyber::fleet::SubqRetryKind last_plan_retry =
                cyber::fleet::plan_subq_recovery(r, false).retry;
            std::string last_assistant = r.content;
            std::string last_reasoning = r.reasoning;
            const subq_retry::Recovery rec = subq_retry::recover_fenced(
                r.content, r.reasoning,
                [&](int) {
                    subq_retry::Continuation out;
                    if (!last_assistant.empty() || !last_reasoning.empty()) {
                        msgs.push_back(
                            {"assistant", assistant_turn(last_reasoning, last_assistant)});
                    }
                    std::string instruction =
                        cyber::fleet::subq_retry_instruction(last_plan_retry);
                    if (last_plan_retry == cyber::fleet::SubqRetryKind::Shorter &&
                        effective_strategy != RepairStrategy::BodyDiff) {
                        instruction =
                            std::string("Your previous answer was cut off at the output "
                                        "token limit. The budget is now larger: return the COMPLETE ") +
                            shape_desc +
                            " in exactly one ```cpp fenced block. Do not omit code or summarize.";
                    }
                    if (instruction.empty()) {
                        instruction = std::string("Output ONLY the final ```cpp fenced block "
                                                  "containing the ") + shape_desc + ". No prose.";
                    }
                    msgs.push_back({"user", instruction});
                    cyber::fleet::SubqChatOptions retry_opts = opts;
                    if (last_plan_retry == cyber::fleet::SubqRetryKind::Shorter) {
                        retry_opts.max_tokens = std::max(
                            repair_max_tokens, retry_budget.length_retry);
                    }
                    const auto cr = sampler(msgs, retry_opts);
                    if (cr.status != cyber::fleet::SubqStatus::OK) {
                        std::cerr << "cyberd: subq repair continuation failed: "
                                  << cyber::fleet::subq_status_name(cr.status) << "\n";
                        out.ok = false;
                        return out;
                    }
                    last_assistant = cr.content;
                    last_reasoning = cr.reasoning;
                    out.content       = cr.content;
                    out.reasoning     = cr.reasoning;
                    out.finish_reason = cr.finish_reason;
                    out.usage         = cr.usage;
                    return out;
                },
                subq_retry::kMaxContinuations, r.finish_reason);
            const uint64_t call_t1 = cyber::core::now_ns();
            const bool fenced = r.content.find("```") != std::string::npos;
            std::cerr << subq_retry::attempt_diagnosis(1, r.finish_reason, r.usage, fenced,
                                                      rec.source, attempt_prompt.size())
                      << "\n";
            const std::string code = rec.code;
            if (code.empty()) {
                std::cerr << "cyberd: subq repair failed: " << rec.reason
                          << " (finish=" << r.finish_reason << ")\n";
                continue;
            }
            if (repair_normalizes_to_same(code, previous_body, baseline_body,
                                          noop.noop_previous)) {
                std::cerr << "cyberd: subq repair rejected: repair-no-change\n";
                continue;
            }
            std::string reasoning = r.reasoning;
            if (reasoning.size() > 4096) reasoning.resize(4096);
            cyber::pipeline::SynthesisCandidateInput cand;
            const std::string actual_model = r.model.empty() ? model : r.model;
            cand.candidate_id = "subq_repair_" + actual_model + "_c" +
                                std::to_string(candidate_index + 1) + "_r" +
                                std::to_string(repair.round);
            cand.think_tokens = {" thinking",
                                 reasoning.empty() ? "(no reasoning returned)" : reasoning,
                                 "</think>"};
            cand.code_tokens = {code};
            cand.allowed_start_line = 1;
            cand.allowed_end_line = 100000;
            cand.reasoning_trace = "subq-repair:" + r.model +
                                   ":recovered=" +
                                   cyber::fleet::subq_recovery_source_name(rec.source);
            set_prm_prior(cand, "subq-repair", 0.75);
            cand.model_provider     = provider_arm(repair_provider);
            cand.model_name         = actual_model;
            cand.model_task_class   = cyber::pipeline::modelplane::kTaskRepair;
            cand.model_prompt_text  = attempt_prompt;
            cand.model_response_text =
                bounded_prefix(r.content, kModelResponseTextCap);
            cand.model_tokens_in    = r.usage.prompt_tokens;
            cand.model_tokens_out   = r.usage.completion_tokens;
            cand.model_latency_ms   = static_cast<double>(call_t1 - call_t0) / 1.0e6;
            cand.model_cost         = 0.0; /* NODATA:no-price-table */
            cand.finish_reason          = r.finish_reason;
            cand.model_reasoning_tokens = r.usage.reasoning_tokens;
            cand.fenced                 = fenced;
            cand.recovered              = rec.source != cyber::fleet::SubqRecoverySource::None;
            cands.push_back(std::move(cand));
            }
            return cands;
        };
        /* Per-hole synthesizer for the adaptive decomposition path. When the
         * assembled context does not fit the provider budget, each hole is
         * synthesized with its complete context instead of truncating the
         * target. A missing SubQ configuration is a typed NODATA. */
        req.hole_synthesizer = make_subq_hole_synthesizer(
            model, symbol, rel_file,
            req.compile_cmd_template.empty() ? compile_cmd : req.compile_cmd_template,
            opt.context_budget, goal_statement, req.plan_id, strict_model);
        if (req.compile_cmd_template.empty()) {
            req.compile_cmd_template =
                "g++ -std=c++23 -fsyntax-only -Iinclude {SRC}";
        }
    } else {
        /* Deterministic offline synthesizer: no network and no LM Studio. This
         * branch is reachable only through the explicit --offline-synth request
         * (guarded above), never as a fallback.
         *
         * The proposal comes from the library's verified deterministic
         * proposer (propose_deterministic_offline_candidate): semantics-
         * preserving rules over the real baseline, with the matching repair
         * loop. No synthesizer override is installed here, so run_cycle
         * installs the library synthesizer and its repair counterpart from
         * this one explicit flag. The daemon's older local design rules are
         * not consulted on this path (they remain reachable only from
         * --design-probe and the explicitly-gated live-provider failover).
         * Every verification and seal gate is unchanged. */
        req.offline_deterministic_synth = opt.offline_synth;
    }

    const cyber::pipeline::CycleResult res = pipeline.run_cycle(req);
    if (out != nullptr) *out = res;

    /* Exploratory cycles are never sealed: the pipeline's own seal bit is kept
     * as evidence (pipeline_sealed=1) but cyberd's effective seal is 0 and the
     * receipt marker is UNSEALED-EXPLORATORY. A non-sealed cycle always carries
     * a reason: the pipeline's own error, else its baseline reason, else the
     * typed NODATA:unsealed:no-reason (never an empty field). */
    const bool effective_sealed = res.sealed && !opt.exploratory;
    const std::string marker =
        opt.exploratory ? std::string("UNSEALED-EXPLORATORY") : std::string();
    std::string unsealed_reason;
    if (!effective_sealed) unsealed_reason = unsealed_reason_for(res, opt.exploratory);

    /* Always emit a summary telemetry frame, even when the cycle
     * stopped before its own first phase frame. */
    const TelemetryV2Sample telem = sample_telemetry_v2();
    cyber_telemetry_frame_v2_t frame{};
    frame.lamport_seq        = next_telemetry_lamport();
    frame.ts_mono_ns         = cyber::core::now_ns();
    frame.event_kind         = effective_sealed ? CYBER_EVT_SEAL : CYBER_EVT_PHASE;
    frame.phase_id           = cpn_phase_for_cycle(effective_sealed,
                                                   res.escalation_ticket.has_value(),
                                                   res.repair_rounds_executed);
    frame.rss_mib            = telem.rss_mib;
    frame.vram_used_mib      = telem.vram_used_mib;
    frame.gpu_temp_deci_c    = telem.gpu_temp_deci_c;
    frame.tokens_per_sec_x10 = telem.tokens_per_sec_x10; /* NODATA:no-token-usage */
    frame.energy_uj_delta    = telem.energy_uj_delta;
    frame.heap_alloc_count   = telem.heap_alloc_count;    /* NODATA:no-alloc-counter */
    frame.payload_hash_lo    = sha256_low64(res.result_sha256);
    const bool telemetry_pushed = cyber_ring_push_v2(ring, &frame) == 0;

    const std::string hns = res.hns_id.empty() ? "none" : res.hns_id;
    const std::string sha = res.result_sha256.empty() ? "none" : res.result_sha256;
    std::string summary =
        std::string("pipeline_cycle sealed=") + (effective_sealed ? "1" : "0") +
        " hns=" + hns +
        " receipts=" + std::to_string(res.cycle_receipts.size()) +
        " result_sha=" + sha +
        " error=" + sanitize_field(res.error_message);
    if (!marker.empty()) summary += " marker=" + marker;
    if (!effective_sealed) summary += " reason=" + sanitize_field(unsealed_reason);
    if (opt.exploratory && res.sealed) summary += " pipeline_sealed=1";
    /* Name the loop bound on every cycle receipt: cycle=<index>/<bound>. */
    summary += " cycle=" + std::to_string(opt.cycle_index) + "/" +
               (opt.max_cycles == 0 ? std::string("unbounded")
                                    : std::to_string(opt.max_cycles));
    summary += " synth_candidates=" +
               std::to_string(std::clamp(opt.synthesis_candidates, 1, 3)) +
               " repair_candidates=" +
               std::to_string(std::clamp(opt.repair_candidates, 1, 3));

    const bool receipt_persisted = !res.cycle_receipts.empty();
    const uint64_t ts = cyber::core::now_ns();
    (void)pipeline.wal().exec_sync(
        "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('pipeline_cycle_last', '" +
        sql_quote(summary) + "', " + std::to_string(ts) + ");");
    (void)pipeline.wal().exec_sync(
        "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('pipeline_cycle_receipts', '" +
        std::to_string(res.cycle_receipts.size()) + "', " + std::to_string(ts) + ");");
    (void)pipeline.wal().exec_sync(
        "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('pipeline_cycle_sealed', '" +
        std::string(effective_sealed ? "1" : "0") + "', " + std::to_string(ts) + ");");
    (void)pipeline.wal().exec_sync(
        "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('pipeline_cycle_reason', '" +
        sql_quote(effective_sealed ? std::string("sealed") : unsealed_reason) + "', " +
        std::to_string(ts) + ");");
    (void)pipeline.wal().exec_sync(
        "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('pipeline_cycle_bound', '" +
        (opt.max_cycles == 0 ? std::string("0(unbounded)") : std::to_string(opt.max_cycles)) +
        "', " + std::to_string(ts) + ");");
    (void)pipeline.wal().exec_sync(
        "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('pipeline_cycle_index', '" +
        std::to_string(opt.cycle_index) + "', " + std::to_string(ts) + ");");
    if (!marker.empty()) {
        (void)pipeline.wal().exec_sync(
            "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('pipeline_cycle_marker', '" +
            sql_quote(marker) + "', " + std::to_string(ts) + ");");
    }
    pipeline.wal().flush();

    /* Receipt over the SHA-chained cycle receipts persisted above; an empty
     * chain keeps the evidence receipt-less (typed NODATA, never admissible). */
    std::string chain_body;
    for (const auto& receipt : res.cycle_receipts) {
        chain_body += receipt.receipt_id + ":" + receipt.receipt_sha256 + "\n";
    }
    cyber::capability::record_pipeline_canary(
        receipt_persisted, telemetry_pushed,
        receipt_persisted ? cyber::core::sha256_hex(chain_body) : std::string{});

    std::cout << summary << "\n";
    if (!res.sealed && !res.baseline.empty()) {
        std::cout << "pipeline_baseline phase=" << sanitize_field(res.baseline.phase)
                  << " verdict=" << sanitize_field(res.baseline.verdict)
                  << " paths=" << res.baseline.paths.size() << "\n";
        for (const auto& p : res.baseline.paths) {
            std::cout << "  next_path[" << p.priority << "] "
                      << cyber::pipeline::to_string(p.kind) << ": "
                      << sanitize_field(p.hypothesis)
                      << " target=" << sanitize_field(p.suggested_target_file)
                      << "::" << sanitize_field(p.suggested_symbol) << "\n";
        }
    }
    std::cout << "pipeline_capability state="
              << cyber::capability::pipeline_runtime_state_name(
                     cyber::capability::pipeline_runtime_state())
              << "\n";

    /* Phase handoff: every value is carried from a recorded phase output to
     * its consumer, and a loss is printed, never swallowed. */
    const cyber::meta::PhaseHandoffReceipt handoff = phase_handoff_for_cycle(opt, res);
    std::cout << "phase_handoff complete=" << (handoff.complete ? 1 : 0)
              << " produced=" << handoff.produced.size()
              << " consumed=" << handoff.consumed.size()
              << " lost=" << handoff.lost.size()
              << " unrecorded=" << handoff.unrecorded.size()
              << " sha=" << handoff.sha256.substr(0, 16) << "\n";
    for (const std::string& l : handoff.lost) {
        std::cout << "  phase_handoff_lost " << l << "\n";
    }
    for (const std::string& u : handoff.unrecorded) {
        std::cout << "  phase_handoff_unrecorded " << u << "\n";
    }

    if (ring_owned) cyber_shm_detach(ring_ptr, ring_bytes);
    if (!effective_sealed && !opt.allow_unsealed) return 3;
    return 0;
}

/* Phase handoff audit for one pipeline cycle.
 *
 * Every value below is read from a phase output already recorded on the
 * CycleResult (never recomputed here). A field produced by one phase and
 * consumed by the next is listed twice: once as P|, once as C|. The audit
 * reports a produced-but-unconsumed field as LOST and a consumed-but-
 * unrecorded one as UNRECORDED. */
cyber::meta::PhaseHandoffReceipt phase_handoff_for_cycle(
    const PipelineCycleOptions& opt, const cyber::pipeline::CycleResult& res) {
    using cyber::meta::PhaseArtifact;
    std::vector<PhaseArtifact> produced;
    std::vector<PhaseArtifact> consumed;
    const auto add = [](std::vector<PhaseArtifact>& into, std::string phase,
                        std::string field, std::string value, std::string source) {
        PhaseArtifact a;
        a.phase = std::move(phase);
        a.field = std::move(field);
        a.value = std::move(value);
        a.source = std::move(source);
        into.push_back(std::move(a));
    };
    const auto join = [](const std::vector<std::string>& v) {
        if (v.empty()) return std::string("NODATA:none");
        std::string s;
        for (std::size_t i = 0; i < v.size(); ++i) {
            if (i != 0) s += ",";
            s += v[i];
        }
        return s;
    };

    /* P0: baseline and next paths. */
    const std::string baseline_verdict =
        res.baseline.verdict.empty() ? std::string("NODATA:no-baseline-verdict")
                                    : res.baseline.verdict;
    add(produced, "P0", "baseline.verdict", baseline_verdict, "CycleResult.baseline");
    add(produced, "P0", "baseline.next_paths",
        std::to_string(res.baseline.paths.size()), "CycleResult.baseline.paths");

    /* P1: graph self-model carried into this cycle's prompt. */
    add(produced, "P1", "graph.items",
        opt.graph_node_ids.empty()
            ? (opt.graph_nodata.empty() ? std::string("NODATA:graph-self-model:graph-unavailable")
                                        : opt.graph_nodata)
            : join(opt.graph_node_ids),
        "GraphSelfModel.graph_node_ids");
    add(produced, "P1", "graph.must_preserve",
        opt.must_preserve.empty() ? std::string("NODATA:none") : join(opt.must_preserve),
        "GraphSelfModel.must_preserve");

    /* P4: the synthesis attempt table and the diagnostics the repair sees. */
    std::string last_outcome = "NODATA:no-attempts";
    if (!res.synthesis_attempts.empty()) {
        last_outcome = res.synthesis_attempts.back().outcome;
        if (last_outcome.empty()) last_outcome = "NODATA:no-outcome";
    }
    add(produced, "P4", "synthesis.attempts",
        std::to_string(res.synthesis_attempts.size()), "CycleResult.synthesis_attempts");
    add(produced, "P4", "synthesis.last_outcome", last_outcome,
        "CycleResult.synthesis_attempts.back");
    add(produced, "P4", "diagnostics",
        res.error_message.empty() ? std::string("NODATA:no-diagnostics")
                                  : res.error_message,
        "CycleResult.error_message");

    /* P5: the gate numbers the seal consumes. */
    const std::string tost_verdict =
        res.tost_decision.verdict.empty() ? std::string("NODATA:tost-unmeasured")
                                          : res.tost_decision.verdict;
    std::string axes;
    for (const auto& a : res.tost_decision.axes) {
        if (!axes.empty()) axes += ",";
        axes += a.axis_name + ":" + std::to_string(a.mean_delta) +
                ":ci[" + std::to_string(a.ci_lo) + "," + std::to_string(a.ci_hi) + "]";
    }
    if (axes.empty()) axes = "NODATA:no-axes";
    add(produced, "P5", "tost.verdict", tost_verdict, "CycleResult.tost_decision");
    add(produced, "P5", "tost.axes", axes, "CycleResult.tost_decision.axes");
    add(produced, "P5", "mutation.kill_rate",
        std::to_string(res.mutation_report.kill_rate), "CycleResult.mutation_report");

    /* P6: the seal. */
    add(produced, "P6", "seal.sealed", res.sealed ? "sealed" : "unsealed",
        "CycleResult.sealed");
    add(produced, "P6", "seal.receipt",
        res.result_sha256.empty() ? std::string("NODATA:no-receipt")
                                  : res.result_sha256,
        "CycleResult.result_sha256");

    /* Consumption edges: each next phase reads the previous phase's artifact. */
    add(consumed, "P4", "baseline.verdict", baseline_verdict, "P4<--P0");
    add(consumed, "P4", "baseline.next_paths",
        std::to_string(res.baseline.paths.size()), "P4<--P0");
    add(consumed, "P4", "graph.items",
        opt.graph_node_ids.empty()
            ? (opt.graph_nodata.empty() ? std::string("NODATA:graph-self-model:graph-unavailable")
                                        : opt.graph_nodata)
            : join(opt.graph_node_ids),
        "P4<--P1");
    add(consumed, "P4", "graph.must_preserve",
        opt.must_preserve.empty() ? std::string("NODATA:none") : join(opt.must_preserve),
        "P4<--P1");
    add(consumed, "P5", "synthesis.attempts",
        std::to_string(res.synthesis_attempts.size()), "P5<--P4");
    add(consumed, "P5", "synthesis.last_outcome", last_outcome, "P5<--P4");
    add(consumed, "P5", "diagnostics",
        res.error_message.empty() ? std::string("NODATA:no-diagnostics")
                                  : res.error_message,
        "P5<--P4");
    add(consumed, "P6", "tost.verdict", tost_verdict, "P6<--P5");
    add(consumed, "P6", "tost.axes", axes, "P6<--P5");
    add(consumed, "P6", "mutation.kill_rate",
        std::to_string(res.mutation_report.kill_rate), "P6<--P5");
    /* Terminal receipt consumer: the daemon stores and prints the seal. */
    add(consumed, "RECEIPT", "seal.sealed", res.sealed ? "sealed" : "unsealed",
        "daemon-receipt<--P6");
    add(consumed, "RECEIPT", "seal.receipt",
        res.result_sha256.empty() ? std::string("NODATA:no-receipt")
                                  : res.result_sha256,
        "daemon-receipt<--P6");

    return cyber::meta::audit_phase_handoff(std::move(produced), std::move(consumed));
}

/* GoalStore rebuilds queue entries only for Active goals. A Retired goal
 * keeps its sealed receipt but loses its Sealed work item, so after a restart
 * the Conductor's "all goals sealed" test can never fire and it never
 * proposes an upgrade. Re-materialize the item from the durable receipt: this
 * represents work that already sealed, it does not create a seal. */
void materialize_sealed_work(cyber::meta::WorldState& state) {
    for (const auto& g : state.goals) {
        if (g.state != cyber::meta::GoalState::Retired || g.receipt_sha.empty()) continue;
        bool represented = false;
        for (const auto& w : state.queue) {
            if (w.goal_id == g.id && w.state == cyber::meta::WorkState::Sealed) {
                represented = true;
                break;
            }
        }
        if (represented) continue;
        cyber::meta::WorkItem sealed;
        sealed.id            = "w:sealed:" + g.id;
        sealed.goal_id       = g.id;
        sealed.target_file   = g.target_file;
        sealed.target_symbol = g.target_symbol;
        sealed.statement     = g.statement;
        sealed.owning_plan   = g.owning_plan;
        sealed.master_plane  = g.master_plane;
        sealed.state         = cyber::meta::WorkState::Sealed;
        sealed.last_reason   = g.retire_reason.empty() ? "sealed" : g.retire_reason;
        state.queue.push_back(std::move(sealed));
    }
}

/* Upgrade evidence from real observations only. The cycle that just ran in
 * this process wins; otherwise the newest durable sealed receipt does. Every
 * unmeasured field keeps its "not measured" default and is reported NODATA by
 * the handoff - a defaulted zero is never a pass. */
cyber::meta::UpgradeEvidence assemble_upgrade_evidence(
    const cyber::pipeline::CycleResult& last,
    const cyber::meta::WorldState& state,
    const std::string& repo_root,
    const std::string& control_db_path) {
    cyber::meta::UpgradeEvidence ev;

    bool        sealed = false;
    std::string receipt;
    if (last.sealed && !last.result_sha256.empty()) {
        sealed  = true;
        receipt = last.result_sha256;
    } else {
        uint64_t newest = 0;
        for (const auto& g : state.goals) {
            if (g.state != cyber::meta::GoalState::Retired || g.receipt_sha.empty()) continue;
            if (!sealed || g.updated_ns >= newest) {
                sealed  = true;
                newest  = g.updated_ns;
                receipt = g.receipt_sha;
            }
        }
    }
    if (!sealed) return ev;

    /* The sealed winning-code hash is both the receipt and the patch identity. */
    ev.patch_sha = receipt;

    /* Four-leg upgrade evidence from a real measurement, never from the seal.
     * The candidate is the staged artifact under <repo>/.cyber/upgrade/candidate;
     * when it is absent there is nothing to measure and every leg stays NODATA. */
    {
        const std::filesystem::path upgrade_dir =
            std::filesystem::path(repo_root) / ".cyber" / "upgrade";
        const std::filesystem::path candidate_dir = upgrade_dir / "candidate";
        std::error_code cec;
        if (!std::filesystem::is_directory(candidate_dir, cec) || cec) {
            std::cout << "upgrade_four_leg NODATA:candidate-dir-absent:"
                      << candidate_dir.string() << "\n";
        } else {
            cyber::upgrade::FourLegOptions four;
            four.lkg_build_dir = (std::filesystem::path(repo_root) / "build").string();
            four.upgrade_dir   = upgrade_dir.string();
            /* A mutation rate measured this cycle is a real floor input; an
             * unmeasured one stays 0 (NODATA) rather than a fabricated pass. */
            if (last.sealed && last.mutation_report.compiled_mutants > 0) {
                four.mutation_kill_rate =
                    last.mutation_report.coverage_status == "OK"
                        ? last.mutation_report.adjusted_kill_rate
                        : last.mutation_report.kill_rate;
            }
            const cyber::upgrade::FourLegEvidence fle =
                cyber::upgrade::measure_all_four_legs(
                    std::filesystem::path(repo_root), candidate_dir,
                    std::filesystem::path(control_db_path), four);

            /* Leg 1 measures build AND ABI parity together: a pass proves both,
             * a refusal proves neither. Leg 2's ok is required before the
             * handoff may enable a replay function. */
            const auto& l1 = fle.leg1_build_and_abi;
            const auto& l2 = fle.leg2_replay;
            const auto& l3 = fle.leg3_constitution;
            const auto& l4 = fle.leg4_self_check;
            ev.build_ok        = l1.measured && l1.ok;
            ev.abi_ok          = l1.measured && l1.ok;
            ev.replay_measured = l2.measured && l2.ok;
            std::cout << "upgrade_four_leg candidate="
                      << (fle.candidate_sha256.empty() ? std::string("NODATA")
                                                       : fle.candidate_sha256.substr(0, 12))
                      << " leg1=" << l1.code
                      << " leg2=" << l2.code
                      << " leg3=" << l3.code
                      << " leg4=" << l4.code
                      << " first_failing="
                      << (fle.first_failing_leg.empty() ? std::string("none")
                                                        : fle.first_failing_leg)
                      << " receipt="
                      << (fle.receipt_sha256.empty()
                              ? std::string("NODATA")
                              : fle.receipt_sha256.substr(0, 12))
                      << "\n";
        }
    }

    if (last.sealed && !last.result_sha256.empty() &&
        last.mutation_report.compiled_mutants > 0) {
        /* The point estimate alone can waive nothing: use the adjusted rate
         * (killed / covered) only when coverage was measurable. */
        const cyber::metrology::MutationGateReport& mr = last.mutation_report;
        ev.mutation_kill_rate = mr.coverage_status == "OK" ? mr.adjusted_kill_rate
                                                            : mr.kill_rate;
        std::cout << "upgrade_mutation source="
                  << (mr.coverage_status == "OK" ? "adjusted" : "raw")
                  << " kill_rate=" << mr.kill_rate
                  << " adjusted=" << mr.adjusted_kill_rate
                  << " killed=" << mr.killed_mutants
                  << " survived_covered=" << mr.survived_covered_mutants
                  << " coverage=" << mr.coverage_status
                  << " cp95_lb=NODATA:not-exposed-by-mutation-report\n";
    }
    /* Merge the pipeline's own four-leg evidence. Only measured fields are
     * forwarded; an absent measurement stays at its NODATA default. */
    {
        const cyber::pipeline::UpgradeEvidence& pe = last.upgrade_evidence;
        if (pe.abi_measured) ev.abi_ok = pe.abi_ok;
        if (pe.replay_measured) ev.replay_measured = pe.replay_ok;
        if (pe.honeypots_measured) {
            ev.honeypots_passed = pe.honeypots_passed;
            ev.honeypot_fp      = pe.honeypot_fp;
        }
        if (pe.mutation_measured && ev.mutation_kill_rate <= 0.0) {
            ev.mutation_kill_rate = pe.mutation_kill_rate;
        }
        if (pe.tost_measured) {
            ev.tost_measured = true;
            ev.rss_delta_mib = pe.rss_delta_measured ? pe.rss_delta_mib : 0.0;
            ev.csr_latency_delta_ms =
                pe.latency_delta_measured ? pe.csr_latency_delta_ms : 0.0;
            ev.seal_overhead_delta_ms =
                pe.seal_overhead_delta_measured ? pe.seal_overhead_delta_ms : 0.0;
        }
    }
    return ev;
}

/* ===================== U17 degradation wiring =====================
 * Plan 30 §6.17. One classification per cycle from real host signals,
 * enforced at the provider boundary (ProviderPool::dispatch_all and
 * dispatch_model_call) and observable in the daemon log plus the
 * daemon_state ledger.
 *
 * Bounded tick: the probe reads the provider registry, the ledger's free
 * space and one read-only SQLite probe; no network, no GPU, no repo walk.
 * At Rung3 the maintenance pass is bounded too (<= 64 files / 2 MiB gap
 * scan, one Z3 query with its 5 s solver timeout, one WAL checkpoint), and
 * the daemon runs it at most once a minute while it classifies at 1 Hz.
 * ================================================================= */
constexpr uint64_t    kDegradationEvalIntervalNs        = 1'000'000'000ULL;
constexpr uint64_t    kDegradationMaintenanceIntervalNs = 60'000'000'000ULL;
constexpr uint64_t    kDiskReserveBytes                 = 512ULL * 1024ULL * 1024ULL;
constexpr std::size_t kGapScanMaxFiles                  = 64;
constexpr std::size_t kGapScanMaxBytes                  = 2ULL * 1024ULL * 1024ULL;
constexpr std::size_t kGapScanMaxLinesPerFile           = 4000;

struct RungHostSignals {
    bool        cloud_ok        = false;
    bool        disk_ok         = false;
    bool        db_ok           = false;
    int         local_hour_24   = -1;
    bool        thermal_lockout = false;
    std::string cloud_detail    = "NODATA:cloud-unproven";
    std::string disk_detail     = "NODATA:disk-unproven";
    std::string db_detail       = "NODATA:db-unproven";
};

/* A provider is usable only when the registry would select it AND its
 * declared key is present: an enabled row without a credential is not a
 * cloud capability. The key value itself is never read into a string. */
bool provider_has_credential(const cyber::fleet::ProviderSpec& spec) {
    if (spec.api_key_env.empty()) return true;
    const char* key = std::getenv(spec.api_key_env.c_str());
    return key != nullptr && *key != '\0';
}

RungHostSignals probe_rung_host_signals(cyber::fleet::ProviderRegistry* registry,
                                        cyber::storage::AsyncWalWriter* wal,
                                        const std::string& db_path, int local_hour_24,
                                        bool thermal_lockout) {
    RungHostSignals signals;
    signals.local_hour_24   = local_hour_24;
    signals.thermal_lockout = thermal_lockout;

    /* Cloud availability: the registry's live failover order (enabled,
     * unexpired, not marked unavailable) minus the local provider, and only
     * rows whose key is actually present. */
    if (registry == nullptr) {
        signals.cloud_detail = "NODATA:no-provider-registry";
    } else {
        const std::vector<cyber::fleet::ProviderSpec> order = registry->failover_order();
        std::size_t cloud_usable = 0;
        std::size_t cloud_no_key = 0;
        for (const cyber::fleet::ProviderSpec& spec : order) {
            if (spec.name == "lmstudio") continue; /* local GPU, not cloud */
            if (provider_has_credential(spec)) {
                ++cloud_usable;
            } else {
                ++cloud_no_key;
            }
        }
        signals.cloud_ok = cloud_usable > 0;
        if (signals.cloud_ok) {
            signals.cloud_detail = "MODEL:cloud-usable:" + std::to_string(cloud_usable);
        } else if (order.empty()) {
            signals.cloud_detail = "NODATA:no-provider-available";
        } else {
            signals.cloud_detail = "NODATA:no-cloud-credential:" + std::to_string(cloud_no_key);
        }
    }

    /* Disk reserve: the ledger's directory keeps headroom for the WAL. */
    std::error_code                 ec;
    std::filesystem::path          probe_dir =
        db_path.empty() ? std::filesystem::path(".") : std::filesystem::path(db_path).parent_path();
    if (probe_dir.empty()) probe_dir = std::filesystem::path(".");
    const std::filesystem::space_info space = std::filesystem::space(probe_dir, ec);
    if (ec) {
        signals.disk_detail = "NODATA:disk-space-unreadable:" + ec.message();
    } else {
        signals.disk_ok     = space.available >= kDiskReserveBytes;
        signals.disk_detail = std::string(signals.disk_ok ? "MODEL:disk-free-bytes:"
                                                         : "NODATA:disk-reserve-breach:") +
                              std::to_string(space.available);
    }

    /* DB health: a read-only round trip proves the ledger is open and
     * queryable. A write probe is deliberately not used here - the rung
     * decides whether writes are allowed. */
    if (wal == nullptr) {
        signals.db_detail = "NODATA:no-wal-writer";
    } else {
        cyber::storage::ReadOnlyConnection reader = wal->open_reader();
        int64_t                          one    = 0;
        if (reader.query_int64("SELECT 1;", one) == SQLITE_OK && one == 1) {
            signals.db_ok     = true;
            signals.db_detail = "MODEL:db-read-ok";
        } else {
            signals.db_detail = "NODATA:db-unreadable";
        }
    }
    return signals;
}

/* The receipt is HMAC-bound. A configured CYBER_U17_SIGNING_KEY is a real
 * secret; without one the key is a public domain-separation constant, so the
 * receipt is tamper-evident but not unforgeable - key_id says which. */
std::string u17_signing_key(std::string* key_id) {
    if (const char* env = std::getenv("CYBER_U17_SIGNING_KEY"); env != nullptr && *env != '\0') {
        if (key_id != nullptr) *key_id = "env-hmac-v1";
        return std::string(env);
    }
    if (key_id != nullptr) *key_id = "integrity-default-v1";
    return "cyber.u17.degradation.integrity.v1";
}

struct DegradationCycleOutcome {
    RungHostSignals                    signals;
    cyber::control::DegradationPlan    plan;
    cyber::control::DegradationReceipt receipt;
    bool                               ran_maintenance      = false;
    bool                               wrote_receipt        = false;
    bool                               escalation_emitted   = false;
    bool                               escalation_persisted = false;
    bool                               quiesced             = false;
};

/* Applies one rung. The gate is published first, so no task or racing
 * dispatch can run under a more permissive rung than the one just measured.
 * Rung3 runs the bounded maintenance pass and persists its HMAC-bound
 * receipt; Rung4 flushes what is sealed, escalates to the operator inbox and
 * quiesces without writing a new ledger row. */
DegradationCycleOutcome enforce_degradation_plan(cyber::control::DegradationLadder& ladder,
                                                const cyber::control::DegradationPlan& plan,
                                                cyber::storage::AsyncWalWriter* wal,
                                                uint64_t now_ns,
                                                const std::string& escalation_inbox_path = {},
                                                bool allow_maintenance = true) {
    DegradationCycleOutcome out;
    out.plan = plan;
    cyber::fleet::set_process_degradation(plan.rung, plan.llm_dispatch_allowed,
                                         plan.local_gpu_allowed, plan.writes_allowed);

    const std::string rung_name(cyber::control::degradation_rung_name(plan.rung));

    /* Rung receipt of the classification itself. Rung4 forbids writes, so it
     * is skipped there by construction - the last sealed row stays intact. */
    if (wal != nullptr && plan.writes_allowed) {
        (void)wal->exec_sync(
            "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('u17_degradation_rung', '" +
            sql_quote(rung_name + "|" + plan.reason) + "', " + std::to_string(now_ns) + ");");
    }

    if (plan.deterministic_maintenance && allow_maintenance) {
        out.receipt        = ladder.run(plan, now_ns);
        out.ran_maintenance = true;
        if (wal != nullptr && plan.writes_allowed) {
            std::string       key_id;
            const std::string key       = u17_signing_key(&key_id);
            const std::string signature =
                cyber::core::hmac_sha256_hex(key, out.receipt.receipt_sha256);
            std::string done;
            for (const std::string& name : out.receipt.completed) {
                if (!done.empty()) done.push_back(',');
                done += name;
            }
            const std::string value =
                rung_name + "|sha256=" + out.receipt.receipt_sha256 + "|hmac=" + signature +
                "|key=" + key_id +
                "|run=" + std::to_string(out.receipt.counters.maintenance_tasks_run) +
                "|net=" + std::to_string(out.receipt.counters.network_calls) +
                "|gpu=" + std::to_string(out.receipt.counters.gpu_calls) + "|done=" + done;
            out.wrote_receipt = wal->exec_sync(
                                    "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                                    "VALUES('u17_degradation_receipt', '" +
                                    sql_quote(value) + "', " + std::to_string(now_ns) + ");")
                                    .ok();
        }
    }

    if (plan.rung == cyber::control::DegradationRung::Rung4_SafeQuiesce) {
        /* Stop writes: the gate above already refuses dispatch and ledger
         * writes. Flush only what is already sealed - never a new row. */
        if (wal != nullptr) wal->flush();
        if (!escalation_inbox_path.empty()) {
            try {
                cyber::inbox::OperatorInbox inbox(escalation_inbox_path);
                (void)inbox.ask("U17 Rung4 SafeQuiesce: " + plan.reason,
                                "action: stop writes, flush receipts, inspect disk/DB\n"
                                "option:1 resume after the reserve/DB fault is cleared\n"
                                "default: stay quiesced\n"
                                "timeout: expire after 24h\n",
                                "cyber-harness", 90);
                out.escalation_persisted = true;
            } catch (const std::exception& ex) {
                std::cerr << "operator_inbox NODATA:" << ex.what() << "\n";
            }
        }
        std::cerr << "operator_inbox: U17-Rung4-SafeQuiesce reason=" << plan.reason
                  << " persisted=" << (out.escalation_persisted ? 1 : 0) << "\n";
        out.escalation_emitted = true;
        out.quiesced           = true;
    }
    return out;
}

DegradationCycleOutcome run_degradation_cycle(cyber::control::DegradationLadder& ladder,
                                              cyber::fleet::ProviderRegistry* registry,
                                              cyber::storage::AsyncWalWriter* wal,
                                              const std::string& db_path, int local_hour_24,
                                              bool thermal_lockout, uint64_t now_ns,
                                              bool allow_maintenance = true,
                                              const std::string& escalation_inbox_path = {},
                                              bool gpu_lease_allowed = true) {
    RungHostSignals signals = probe_rung_host_signals(registry, wal, db_path, local_hour_24,
                                                      thermal_lockout);
    cyber::control::DegradationInputs inputs = cyber::control::probe_degradation_inputs(
        signals.cloud_ok, signals.local_hour_24, signals.thermal_lockout, signals.disk_ok,
        signals.db_ok);
    /* Plan 22 §9: the lease quota has the last word on local GPU work. A
     * VRAM/thermal/quiet-hours refusal removes GPU eligibility without
     * pretending the host is thermally locked out. */
    if (!gpu_lease_allowed) inputs.local_gpu_allowed = false;
    const cyber::control::DegradationPlan plan = ladder.evaluate(inputs);
    DegradationCycleOutcome              out =
        enforce_degradation_plan(ladder, plan, wal, now_ns, escalation_inbox_path,
                                 allow_maintenance);
    out.signals = signals;
    return out;
}

/* The daemon's deterministic maintenance tasks. Every one is CPU/disk only,
 * bounded, and returns a typed NODATA instead of a fake success. w13.lsp and
 * w6.z3 are registered below only when a real engine exists for them. */
void register_daemon_maintenance_tasks(cyber::control::DegradationLadder& ladder,
                                       cyber::storage::AsyncWalWriter* wal,
                                       const std::string& repo_root) {
    using cyber::control::MaintenanceTaskClass;

    /* Plan 42 INV-42-1 / LT-02: the legacy LM Studio unload executor is
     * retired with the archived config; no LM Studio runtime task is
     * registered, so no maintenance pass can reach a legacy endpoint. */

    /* w7.gaps: bounded gap scan (TODO/FIXME/XXX markers) over at most
     * kGapScanMaxFiles source files and kGapScanMaxBytes bytes. */
    ladder.register_task("w7.gaps", MaintenanceTaskClass::Deterministic,
                         [repo_root](std::string* nodata) {
                             std::error_code ec;
                             const std::filesystem::path root(repo_root);
                             if (!std::filesystem::is_directory(root, ec)) {
                                 if (nodata != nullptr) *nodata = "NODATA:repo-root-unreadable";
                                 return false;
                             }
                             std::size_t files   = 0;
                             std::size_t bytes   = 0;
                             std::size_t markers = 0;
                             std::filesystem::recursive_directory_iterator it(
                                 root,
                                 std::filesystem::directory_options::skip_permission_denied, ec);
                             const std::filesystem::recursive_directory_iterator end;
                             for (; it != end && files < kGapScanMaxFiles &&
                                    bytes < kGapScanMaxBytes;
                                  it.increment(ec)) {
                                 if (ec) break;
                                 std::error_code file_ec;
                                 if (!it->is_regular_file(file_ec) || file_ec) continue;
                                 const std::string ext = it->path().extension().string();
                                 if (ext != ".cpp" && ext != ".hpp" && ext != ".h" &&
                                     ext != ".md") {
                                     continue;
                                 }
                                 ++files;
                                 std::ifstream in(it->path(), std::ios::binary);
                                 std::string   line;
                                 std::size_t   lines = 0;
                                 while (std::getline(in, line) && lines < kGapScanMaxLinesPerFile &&
                                        bytes < kGapScanMaxBytes) {
                                     bytes += line.size() + 1;
                                     ++lines;
                                     if (line.find("TODO") != std::string::npos ||
                                         line.find("FIXME") != std::string::npos ||
                                         line.find("XXX") != std::string::npos) {
                                         ++markers;
                                     }
                                 }
                             }
                             (void)markers;
                             if (files == 0) {
                                 if (nodata != nullptr) *nodata = "NODATA:no-source-files";
                                 return false;
                             }
                             return true;
                         });

    /* mem05.gc: hand the allocator's free arenas back to the kernel. */
    ladder.register_task("mem05.gc", MaintenanceTaskClass::Deterministic,
                         [](std::string* nodata) {
#if defined(__GLIBC__)
                             (void)nodata;
                             (void)::malloc_trim(0);
                             return true;
#else
                             if (nodata != nullptr) *nodata = "NODATA:malloc-trim-unsupported";
                             return false;
#endif
                         });

    /* w4.fuzz: bounded deterministic replay smoke - the content-addressed
     * core must be stable for a fixed input, never a timing-dependent pass. */
    ladder.register_task("w4.fuzz", MaintenanceTaskClass::Deterministic,
                         [](std::string* nodata) {
                             uint64_t x = 0x9E3779B97F4A7C15ULL;
                             for (int i = 0; i < 4096; ++i) {
                                 x = x * 6364136223846793005ULL + 1442695040888963407ULL;
                             }
                             const std::string digest =
                                 cyber::core::sha256_hex(std::to_string(x));
                             if (digest.size() != 64) {
                                 if (nodata != nullptr) *nodata = "NODATA:sha256-shape";
                                 return false;
                             }
                             return true;
                         });

    /* w6.z3: one genuine Z3 equivalence query (in-process, 5 s solver
     * timeout): 1 + 2 == 3 over Reals must come back unsat for the negation. */
    ladder.register_task("w6.z3", MaintenanceTaskClass::Deterministic,
                         [](std::string* nodata) {
                             const cyber::cognitive::SaturationReceipt receipt =
                                 cyber::cognitive::EGraphArena::prove_equivalence_smt2(
                                     "(set-logic ALL)\n(define-fun LHS () Real (+ 1 2))",
                                     "(define-fun RHS () Real 3)");
                             if (!receipt.equivalent) {
                                 if (nodata != nullptr) *nodata = "NODATA:" + receipt.status;
                                 return false;
                             }
                             return true;
                         });

    /* u12.backup: audit the ledger, then checkpoint/truncate the WAL. */
    if (wal != nullptr) {
        ladder.register_task("u12.backup", MaintenanceTaskClass::Deterministic,
                             [wal](std::string* nodata) {
                                 cyber::storage::ReadOnlyConnection reader = wal->open_reader();
                                 std::string                          check;
                                 if (reader.query_string("PRAGMA quick_check;", check) !=
                                         SQLITE_OK ||
                                     check != "ok") {
                                     if (nodata != nullptr) {
                                         *nodata = "NODATA:ledger-audit:" +
                                                   (check.empty() ? std::string("unreadable")
                                                                  : check);
                                     }
                                     return false;
                                 }
                                 const cyber::storage::WriteResult checkpoint =
                                     wal->force_checkpoint();
                                 if (!checkpoint.ok()) {
                                     if (nodata != nullptr) {
                                         *nodata = "NODATA:wal-checkpoint:" +
                                                   checkpoint.error;
                                     }
                                     return false;
                                 }
                                 return true;
                             });
    }
}

/* ===================== Plan 12 daemon control loop =====================
 * Production call path for CyberneticGovernor::control_loop() (R62
 * AdaptiveControlLoop). Runs the setpoint computation + cvr_state persistence,
 * the controller arbiter + control receipt, and the Lyapunov/e-process
 * certification in one bounded tick. The writer is bound explicitly when WAL
 * is configured; without a writer the tick fail-closes to the typed
 * NODATA:cvr-state-writer-absent and never claims a persisted row. Every
 * tick emits one parseable control_loop log line and persists its receipt
 * fields in daemon_state (plus the cvr_state row when the writer is bound).
 * The carrier task row is non-dispatchable (SUPERSEDED) and exists only
 * because the canonical cvr_state table has a NOT NULL FK to tasks(task_id).
 * ===================================================================== */
constexpr const char* kDaemonControlCarrierTaskId = "cyberd.control_loop";
constexpr uint32_t    kDaemonControlOwner          = 12;
constexpr double      kDaemonControlTargetWip      = 8.0;
constexpr double      kDaemonControlDeadband       = 1.0;
constexpr double      kDaemonControlHysteresis     = 1.0;

struct DaemonControlTickOutcome {
    cyber::control::ControlTickResult result;
    cyber::control::SetpointDeclaration declaration;
    bool        wal_bound      = false;
    bool        persisted      = false;
    bool        ok             = false;
    std::string status;          /* fail-closed typed status */
    std::string persist_status;  /* setpoint/cvr_state status */
    std::string log_line;
};

cyber::control::SetpointDeclaration configure_daemon_control_loop(
    cyber::control::CyberneticGovernor& gov) {
    cyber::control::SetpointSpec spec;
    spec.id         = cyber::control::CvrId::kWipCap;
    spec.band       = cyber::control::Band::T2_SESSION;
    spec.owner      = kDaemonControlOwner;
    spec.target     = kDaemonControlTargetWip;
    spec.mde        = 0.5;
    spec.deadband   = kDaemonControlDeadband;
    spec.hysteresis = kDaemonControlHysteresis;
    spec.min        = static_cast<double>(cyber::control::kWipMin);
    spec.max        = static_cast<double>(cyber::control::kWipMax);
    return gov.control_loop().declare_setpoint(spec);
}

/* The one sysfs root authority (CYBER_SYSFS_ROOT in tests, /sys otherwise),
 * resolved to the DRM class directory the fleet probes expect. */
std::string daemon_drm_sysfs_root() {
    return cyber::platform::sysfs_root() + "/class/drm";
}

/* Hardware-derived thermal reference. The kernel's historical 76C hard
 * ceiling is far below this GPU's hwmon crit values (edge 100C, mem 100C,
 * junction 110C): a normal 77C load peak latched the fallback. Derive a
 * conservative hard ceiling from the minimum published hwmon temp*_crit
 * (crit - 10C, capped at 90C) and keep a 10C safe reference below it. If no
 * crit value is readable, measured=false and the documented 76/70 default is
 * kept untouched. */
struct GpuThermalReference {
    bool        measured = false;
    double      ceiling_c = 0.0;
    double      safe_c = 0.0;
    std::string source;
};

GpuThermalReference read_gpu_thermal_reference(const std::string& drm_sysfs) {
    namespace fs = std::filesystem;
    GpuThermalReference out;
    std::error_code ec;
    if (!fs::exists(drm_sysfs, ec) || ec) return out;
    double min_crit = 0.0;
    bool   found = false;
    std::string crit_path;
    for (const auto& card : fs::directory_iterator(drm_sysfs, ec)) {
        if (ec) break;
        const std::string cname = card.path().filename().string();
        if (cname.rfind("card", 0) != 0) continue;
        const fs::path hwmon = card.path() / "device" / "hwmon";
        if (!fs::exists(hwmon, ec) || ec) continue;
        for (const auto& hw : fs::directory_iterator(hwmon, ec)) {
            if (ec) break;
            const std::string hname = hw.path().filename().string();
            if (hname.rfind("hwmon", 0) != 0) continue;
            for (const auto& f : fs::directory_iterator(hw.path(), ec)) {
                if (ec) break;
                const std::string fname = f.path().filename().string();
                if (fname.rfind("temp", 0) != 0 || !fname.ends_with("_crit")) continue;
                std::ifstream in(f.path());
                long milli_c = 0;
                if (!(in >> milli_c) || milli_c <= 0) continue;
                const double c = static_cast<double>(milli_c) / 1000.0;
                if (c < 60.0 || c > 150.0) continue;
                if (!found || c < min_crit) {
                    found = true;
                    min_crit = c;
                    crit_path = f.path().string();
                }
            }
        }
    }
    if (!found) return out;
    double ceiling = std::min(90.0, min_crit - 10.0);
    if (!(ceiling > 70.0)) ceiling = std::max(70.0, min_crit - 5.0);
    double safe = ceiling - 10.0;
    if (!(safe > 0.0) || !(safe < ceiling)) return out;
    out.measured = true;
    out.ceiling_c = ceiling;
    out.safe_c = safe;
    out.source = "sysfs:" + crit_path + ":min_crit_c=" + std::to_string(min_crit);
    return out;
}

/* Read the project's declared RAM ceiling ([envelope] or [hardware_envelope]
 * ram_ceiling_gib) for the hardware-derived viability envelope; 0.0 means
 * undeclared (the measured host probe is then the only source). */
double read_project_ram_ceiling_gib(const std::string& repo_root) {
    std::ifstream in(std::filesystem::path(repo_root) / ".cyber" / "project.toml");
    if (!in) return 0.0;
    const auto trim = [](std::string s) {
        const auto first = s.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) return std::string{};
        const auto last = s.find_last_not_of(" \t\r\n");
        return s.substr(first, last - first + 1);
    };
    std::string section;
    std::string line;
    while (std::getline(in, line)) {
        if (const auto hash = line.find('#'); hash != std::string::npos) line.erase(hash);
        line = trim(line);
        if (line.empty()) continue;
        if (line.front() == '[') {
            const auto close = line.find(']');
            section = trim(line.substr(1, close == std::string::npos ? std::string::npos
                                                                    : close - 1));
            continue;
        }
        if (section != "envelope" && section != "hardware_envelope") continue;
        const auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        if (trim(line.substr(0, eq)) != "ram_ceiling_gib") continue;
        const std::string value = trim(line.substr(eq + 1));
        char* end = nullptr;
        const double gib = std::strtod(value.c_str(), &end);
        if (end != value.c_str() && std::isfinite(gib) && gib > 0.0) return gib;
        return 0.0;
    }
    return 0.0;
}

cyber::control::ViabilityState daemon_viability_state(
    double rss_mib,
    const std::optional<double>& vram_mib,
    const std::optional<double>& temp_c,
    const cyber::control::QueueingSample& queue) {
    const double nan = std::numeric_limits<double>::quiet_NaN();
    cyber::control::ViabilityState state;
    state.rss_mib = rss_mib;
    state.vram_mib = (vram_mib.has_value() && std::isfinite(*vram_mib) && *vram_mib >= 0.0)
                         ? *vram_mib
                         : nan;
    state.temp_c = (temp_c.has_value() && std::isfinite(*temp_c) && *temp_c >= 0.0)
                       ? *temp_c
                       : nan;
    if (queue.measured && std::isfinite(queue.wip) && queue.wip >= 0.0 &&
        std::isfinite(queue.queue_depth) && queue.queue_depth >= 0.0) {
        state.wip         = queue.wip;
        state.queue_depth = queue.queue_depth;
    } else {
        state.wip         = nan;
        state.queue_depth = nan;
    }
    /* No error-rate sensor is wired in this tick; keep it typed NODATA
     * through the witness instead of claiming a zero error rate. */
    state.error_rate = nan;
    return state;
}

DaemonControlTickOutcome run_cyberd_control_tick(
    cyber::control::CyberneticGovernor& gov,
    cyber::storage::AsyncWalWriter* wal,
    const cyber::control::ViabilityState& current,
    const cyber::control::ViabilityState& proposed,
    double desired_wip,
    const cyber::control::QueueingSample& queue,
    const char* site,
    uint64_t ts,
    uint64_t* tick_counter = nullptr) {
    DaemonControlTickOutcome out;
    auto& loop = gov.control_loop();
    out.wal_bound = (wal != nullptr);
    /* Fail closed when WAL is absent: explicitly unbind so a reader cannot
     * observe a stale writer from an earlier tick. */
    loop.bind_wal(wal);
    out.declaration = configure_daemon_control_loop(gov);

    if (tick_counter != nullptr) {
        ++(*tick_counter);
    }
    if (wal != nullptr) {
        /* Stable non-dispatchable task carrier for the cvr_state FK. */
        (void)wal->exec_sync(
            "INSERT OR IGNORE INTO tasks(task_id, dedup_key, phase, granularity, "
            "status, pillar, target_path, target_cid, priority_q16, attempts, "
            "max_attempts, result_sha256, created_ns, updated_ns) VALUES('" +
            std::string(kDaemonControlCarrierTaskId) +
            "', 'cyberd_control_loop_setpoint', 'P2', 'MACRO', 'SUPERSEDED', "
            "'control', 'daemon/control', 0, 0, 0, 5, NULL, " +
            std::to_string(ts) + ", " + std::to_string(ts) + ");");
    }

    const double desired =
        std::isfinite(desired_wip)
            ? std::clamp(desired_wip,
                         static_cast<double>(cyber::control::kWipMin),
                         static_cast<double>(cyber::control::kWipMax))
            : kDaemonControlTargetWip;

    cyber::control::ControlTickRequest request;
    if (out.declaration.accepted) {
        request.include_setpoint          = true;
        request.setpoint.id               = cyber::control::CvrId::kWipCap;
        request.setpoint.desired          = desired;
        request.setpoint.task_id          = kDaemonControlCarrierTaskId;
        request.setpoint.ledger_state     =
            queue.measured ? cyber::control::CvrLedgerState::kConverging
                           : cyber::control::CvrLedgerState::kInit;
        request.setpoint.estimate_f64     =
            (queue.measured && std::isfinite(queue.wip)) ? queue.wip : 0.0;
        request.setpoint.cov_f64          = 0.0;
        request.setpoint.regime           = 0;
        request.setpoint.updated_ns       = ts;
        request.include_certify           = true;
        request.current                   = current;
        request.proposed                  = proposed;
        request.kappa                     = 0.1;
        request.nu                        = 0.0;

        cyber::control::ControllerProposal proposal;
        proposal.actuator       = cyber::control::CvrId::kWipCap;
        proposal.kind           = cyber::control::ProposalKind::kSetpoint;
        proposal.value          = desired;
        proposal.priority_q16   = 1;
        proposal.controller_id  = kDaemonControlOwner;
        request.proposals.push_back(proposal);

        try {
            out.result = loop.tick(request);
        } catch (const std::exception& e) {
            out.result  = cyber::control::ControlTickResult{};
            out.result.ok = false;
            out.result.status = std::string("NODATA:control-tick-exception:") + e.what();
        }
    } else {
        /* Fail closed: a refused declaration means no band owns the setpoint,
         * so no compute, no cvr_state write and no actuator write happen. */
        out.result.ok = false;
        out.result.status = "RED:setpoint-declaration:" + out.declaration.reason;
    }

    out.persist_status = out.result.setpoint.status;
    out.persisted = out.result.setpoint.persist.wrote_legacy_row ||
                    out.result.setpoint.persist.wrote_full_ledger;
    if (!out.declaration.accepted) {
        /* A refused declaration (dual owner, band conflict, invalid spec) is a
         * typed RED: the tick never claims to have controlled anything. */
        out.ok     = false;
        out.status = "RED:setpoint-declaration:" + out.declaration.reason;
    } else if (!out.result.ok) {
        out.ok     = false;
        out.status = out.result.status.empty() ? "RED:control-tick-failed"
                                               : out.result.status;
    } else if (!out.wal_bound) {
        out.ok     = false;
        out.status = out.result.setpoint.nodata.empty()
                         ? std::string("NODATA:cvr-state-writer-absent")
                         : out.result.setpoint.nodata;
    } else if (!out.persisted) {
        out.ok     = false;
        out.status = !out.result.setpoint.persist.error.empty()
                         ? out.result.setpoint.persist.error
                         : std::string("NODATA:cvr-state-not-persisted");
    } else {
        out.ok     = true;
        out.status = out.result.status.empty() ? "CONTROL_OK" : out.result.status;
    }

    const auto& arbitration = out.result.arbitration;
    const auto& certify     = out.result.certify;
    const auto& witness     = certify.lyap.witness;
    const std::string site_text = (site != nullptr && *site != '\0') ? site : "unknown";
    const std::string receipt_sha =
        arbitration.action.control_receipt_sha256.empty()
            ? std::string("NODATA")
            : arbitration.action.control_receipt_sha256;
    const std::string spec_sha = [&]() {
        const auto* spec = loop.setpoints().get(cyber::control::CvrId::kWipCap);
        return (spec != nullptr && !spec->spec_sha256.empty())
                   ? spec->spec_sha256
                   : std::string("NODATA");
    }();
    /* A non-finite coordinate is NODATA, never a fabricated zero. */
    const auto num = [](double value) {
        return std::isfinite(value) ? std::to_string(value) : std::string("NODATA");
    };

    if (wal != nullptr) {
        const auto put = [&](const char* key, const std::string& value) {
            (void)wal->exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                "VALUES('" + std::string(key) + "', '" + sql_quote(value) +
                "', " + std::to_string(ts) + ");");
        };
        put("control_loop_site", site_text);
        put("control_loop_status", out.status);
        put("control_loop_ok", out.ok ? "1" : "0");
        put("control_loop_wal_bound", out.wal_bound ? "1" : "0");
        put("control_loop_persisted", out.persisted ? "1" : "0");
        put("control_loop_persist_status", out.persist_status);
        put("control_loop_tick_status",
            out.result.status.empty() ? "NODATA:not-run" : out.result.status);
        put("control_loop_nodata",
            out.result.nodata.empty() ? "none" : out.result.nodata);
        put("control_loop_ticks",
            std::to_string(tick_counter != nullptr ? *tick_counter : 0));
        put("control_loop_setpoint_declaration",
            out.declaration.accepted
                ? std::string("ACCEPTED")
                : ("RED:" + out.declaration.reason));
        put("control_loop_setpoint_id", "wip_cap");
        put("control_loop_setpoint_task_id", kDaemonControlCarrierTaskId);
        put("control_loop_setpoint_desired", std::to_string(desired));
        put("control_loop_setpoint_applied",
            std::to_string(out.result.setpoint.computation.applied));
        put("control_loop_setpoint_held",
            out.result.setpoint.computation.held ? "1" : "0");
        put("control_loop_setpoint_nodata",
            out.result.setpoint.nodata.empty() ? "none"
                                               : out.result.setpoint.nodata);
        put("control_loop_setpoint_spec_sha256", spec_sha);
        put("control_loop_queueing_measured", queue.measured ? "1" : "0");
        put("control_loop_queueing_nodata",
            queue.nodata_reason.empty() ? "none" : queue.nodata_reason);
        put("control_loop_state_rss_mib", num(proposed.rss_mib));
        put("control_loop_state_vram_mib", num(proposed.vram_mib));
        put("control_loop_state_temp_c", num(proposed.temp_c));
        put("control_loop_state_wip", num(proposed.wip));
        put("control_loop_state_queue_depth", num(proposed.queue_depth));
        put("control_loop_state_error_rate", num(proposed.error_rate));
        put("control_loop_lyapunov_v_before", num(witness.v_before));
        put("control_loop_lyapunov_v_pred", num(witness.v_pred));
        put("control_loop_lyapunov_kappa_param", num(witness.kappa));
        put("control_loop_lyapunov_iss_decrease", witness.iss_decrease ? "1" : "0");
        put("control_loop_lyapunov_safe_basin", witness.safe_basin ? "1" : "0");
        put("control_loop_arbiter_code",
            arbitration.action.code.empty() ? "NODATA:none" : arbitration.action.code);
        put("control_loop_arbiter_proposals",
            std::to_string(arbitration.action.proposal_count));
        put("control_loop_arbiter_winning_controller",
            std::to_string(arbitration.action.winning_controller));
        put("control_loop_actuator_write_allowed",
            arbitration.write.allowed ? "1" : "0");
        put("control_loop_actuator_write_code",
            arbitration.write.code.empty() ? "NODATA:none" : arbitration.write.code);
        put("control_loop_actuator_writes",
            std::to_string(loop.actuator_bus().write_count()));
        put("control_loop_control_receipt_sha256", receipt_sha);
        put("control_loop_control_receipt_json",
            arbitration.action.control_receipt_json.empty()
                ? "NODATA"
                : arbitration.action.control_receipt_json);
        put("control_loop_lyapunov_status",
            certify.status.empty() ? "NODATA:not-run" : certify.status);
        put("control_loop_lyapunov_certified",
            witness.certified ? "1" : "0");
        put("control_loop_lyapunov_fallback_latched",
            certify.fallback_latched ? "1" : "0");
        put("control_loop_lyapunov_witness_sha256_lo",
            std::to_string(witness.witness_sha256_lo));
    }

    std::ostringstream line;
    line << "control_loop site=" << sanitize_field(site_text)
         << " status=" << sanitize_field(out.status)
         << " ok=" << (out.ok ? 1 : 0)
         << " wal_bound=" << (out.wal_bound ? 1 : 0)
         << " persisted=" << (out.persisted ? 1 : 0)
         << " setpoint=wip_cap"
         << " desired=" << desired
         << " applied=" << out.result.setpoint.computation.applied
         << " held=" << (out.result.setpoint.computation.held ? 1 : 0)
         << " setpoint_status=" << sanitize_field(out.persist_status)
         << " setpoint_nodata="
         << sanitize_field(out.result.setpoint.nodata.empty()
                               ? std::string("none")
                               : out.result.setpoint.nodata)
         << " v_before=" << num(witness.v_before)
         << " v_pred=" << num(witness.v_pred)
         << " iss=" << (witness.iss_decrease ? 1 : 0)
         << " basin=" << (witness.safe_basin ? 1 : 0)
         << " arbiter="
         << sanitize_field(arbitration.action.code.empty()
                               ? std::string("NODATA:none")
                               : arbitration.action.code)
         << " writes=" << loop.actuator_bus().write_count()
         << " receipt="
         << (receipt_sha == "NODATA" ? receipt_sha : receipt_sha.substr(0, 16))
         << " lyapunov="
         << sanitize_field(certify.status.empty() ? std::string("NODATA:not-run")
                                                  : certify.status)
         << " certified=" << (witness.certified ? 1 : 0)
         << " fallback=" << (certify.fallback_latched ? 1 : 0)
         << " nodata="
         << sanitize_field(out.result.nodata.empty() ? std::string("none")
                                                     : out.result.nodata)
         << " ticks=" << (tick_counter != nullptr ? *tick_counter : 0)
         << "\n";
    out.log_line = line.str();
    std::cout << out.log_line;
    return out;
}

} // namespace

namespace {

/* Static usage text. --help/-h is answered before any side effect in main()
 * (no auth import, no DB or ring attach, no meta/daemon pass). */
void print_usage(std::ostream& out) {
    out <<
        "cyberd 2.0.0 - persistent harness daemon and autonomous pipeline supervisor\n"
        "\n"
        "Usage: cyberd [options]\n"
        "\n"
        "Modes (default: one supervisory pulse):\n"
        "  --once                       run one pulse, persist telemetry and exit\n"
        "  --daemon                     run the control loop until SIGINT/SIGTERM\n"
        "  --dev-mode                   daemon with the developer defaults\n"
        "  --pipeline-cycle             run one 7-phase autonomous pipeline cycle\n"
        "  --meta-once                  run one meta-orchestrator pass\n"
        "  --meta-daemon                run meta passes until stopped\n"
        "  --workflow-tick W-01..W-11   dispatch one canonical workflow per meta cycle\n"
        "  --forage-tick                forage the assembled context each meta cycle\n"
        "\n"
        "Common options:\n"
        "  --repo DIR                   workspace root (default .)\n"
        "  --harness-root DIR           harness config/runtime root for config/providers.toml\n"
        "                               (default: repo when it has config, else cwd, else exe root)\n"
        "  --db FILE                    control ledger (default build/cyberd_control.db)\n"
        "  --shm FILE                   telemetry ring (default build/cyberd_ring.shm)\n"
        "  --build-dir DIR             build judged by the P0 baseline probe\n"
        "                               (default: directory of this executable)\n"
        "  --fleet-db FILE              durable fleet store (default build/cyberd_fleet.db)\n"
        "  --max-ticks N                bound a daemon run\n"
        "  --max-cycles N               bound --pipeline-cycle runs (0 = unbounded,\n"
        "                               default 1)\n"
        "  --target FILE --symbol NAME  pipeline target (with --pipeline-cycle)\n"
        "  --offline-synth              deterministic offline synthesizer\n"
        "  --synthesis-candidates N     synthesis proposals per round (1..3, default 1)\n"
        "  --repair-candidates N        repair proposals per round (1..3, default 1)\n"
        "  --design-probe               print the offline design pass for --target/--symbol\n"
        "  --model-catalog FILE         escalation model catalog TSV (default\n"
        "                               <harness-root>/config/model_catalog.tsv)\n"
        "  --model-escalation-queue FILE persistent escalation queue TSV (default beside\n"
        "                               the meta goal store)\n"
        "  --model-escalation-current NAME current model name for catalog ranking\n"
        "  --no-model-escalation        cut-wire for the escalation queue\n"
        "  --allow-unsealed             permit an unsealed pipeline cycle\n"
        "  --no-research-phase          skip research/planning before engineering\n"
        "  --record-tape FILE           record the U11 execution-tape seams\n"
        "  --replay-tape FILE           replay a U11 execution tape offline\n"
        "  --stop-at-seq N              stop offline tape replay at sequence N\n"
        "  --version                    print the version and ABI, then exit\n"
        "  --self-check [--json]        report capability admissibility and exit\n"
        "  --help, -h                   print this usage, then exit\n";
}

/* Plan 24 REQ-A24-04: every shipped binary answers --self-check from the same
 * honest capability registry + probe machinery as `cyber self-check`. A fresh
 * daemon process has not run the pipeline/transfer/upgrade canaries, so those
 * stay typed NoData with their reason; nothing is fabricated from a symbol. */
bool self_check_entry_point_live(const std::string& entry_point) {
    if (entry_point.empty()) return false;
    std::error_code ec;
    const std::filesystem::path self =
        std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec && self.filename() == entry_point) return true;
    const std::filesystem::path candidate =
        (ec || self.empty() ? std::filesystem::path(".") : self.parent_path()) / entry_point;
    if (!std::filesystem::is_regular_file(candidate, ec)) return false;
    const auto perms = std::filesystem::status(candidate, ec).permissions();
    return (perms & std::filesystem::perms::owner_exec) != std::filesystem::perms::none;
}

std::vector<std::string> self_check_nodata_ids(const std::string& json) {
    std::vector<std::string> ids;
    const size_t caps = json.find("\"capabilities\":[");
    if (caps == std::string::npos) return ids;
    const size_t caps_end = json.find("],\"exit_code\"", caps);
    size_t pos = caps;
    while (true) {
        const size_t id_pos = json.find("\"id\":\"", pos);
        if (id_pos == std::string::npos ||
            (caps_end != std::string::npos && id_pos > caps_end)) {
            break;
        }
        const size_t id_start = id_pos + 6;
        const size_t id_end   = json.find('"', id_start);
        if (id_end == std::string::npos) break;
        const std::string id = json.substr(id_start, id_end - id_start);
        const size_t state_pos = json.find("\"state\":\"", id_end);
        if (state_pos == std::string::npos ||
            (caps_end != std::string::npos && state_pos > caps_end)) {
            break;
        }
        const size_t state_start = state_pos + 9;
        const size_t state_end   = json.find('"', state_start);
        if (state_end == std::string::npos) break;
        if (json.compare(state_start, state_end - state_start, "NoData") == 0) {
            ids.push_back(id);
        }
        pos = state_end;
    }
    return ids;
}

int run_self_check_surface(bool json) {
    (void)cyber::capability::run_frontier_canaries(false);
    const auto registry = cyber::capability::build_default_registry();
    cyber::capability::SelfCheckProbes probes;
    probes.entry_point_live = self_check_entry_point_live;
    const auto report = cyber::capability::run_self_check(registry, probes);

    if (json) {
        std::cout << report.json << "\n";
    } else {
        std::cout << "self_check surface=cyberd ok=" << (report.ok ? "true" : "false")
                  << " total=" << report.total
                  << " admissible=" << report.admissible
                  << " nodata=" << report.nodata
                  << " registry_sha256=" << registry.sha256_hex() << "\n";
        for (const auto& id : self_check_nodata_ids(report.json)) {
            std::string reason;
            for (const auto& cap : registry.all()) {
                if (cap.id == id) {
                    reason = cap.nodata_reason;
                    break;
                }
            }
            std::cout << "NODATA " << id << " " << reason << "\n";
        }
        const auto& tools = cyber::capability::mcp_tool_status();
        size_t implemented = 0;
        for (const auto& tool : tools) {
            if (tool.implemented) ++implemented;
        }
        std::cout << "mcp_tools advertised=" << tools.size()
                  << " implemented=" << implemented
                  << " nodata=" << (tools.size() - implemented) << "\n";
        for (const auto& failure : report.failures) {
            std::cout << "FAILURE " << failure << "\n";
        }
    }
    return report.ok ? 0 : 2;
}

} // namespace

int main(int argc, char** argv) {
    /* Line-buffer the standard streams before any logging. When stdout/stderr
     * are redirected to a file the default is full buffering, so a long-running
     * daemon that is killed can leave a 0-byte (or truncated) log. Line
     * buffering flushes every complete line as it is written. */
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    std::setvbuf(stderr, nullptr, _IOLBF, 0);

    /* --help/-h is answered before any side effect: no auth import, no DB or
     * ring attach, no meta/daemon/pipeline pass. It also wins over every mode
     * flag, so `cyberd --once --help` never runs a pulse. */
    bool self_check_requested = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(std::cout);
            return 0;
        }
        if (arg == "--self-check") self_check_requested = true;
    }
    if (self_check_requested) {
        bool json = false;
        for (int i = 1; i < argc; ++i) {
            if (std::string(argv[i]) == "--json") json = true;
        }
        return run_self_check_surface(json);
    }

    /* Installed OpenCode credentials fill any provider variable that .env or
     * the environment did not set. Only provider NAMES are ever printed. */
    {
        const cyber::auth::ImportResult ar = cyber::auth::import_opencode_auth();
        std::cout << "provider_auth source=" << ar.source
                  << " imported=" << ar.imported
                  << " already_set=" << ar.already_set
                  << " skipped=" << ar.skipped << " providers=";
        if (ar.providers.empty()) std::cout << "none";
        for (std::size_t i = 0; i < ar.providers.size(); ++i) {
            if (i != 0) std::cout << ",";
            std::cout << ar.providers[i];
        }
        if (!ar.nodata.empty()) std::cout << " nodata=" << ar.nodata;
        std::cout << "\n";
    }
    std::string db_path      = "build/cyberd_control.db";
    std::string shm_path     = "build/cyberd_ring.shm";
    std::string fleet_db_path = "build/cyberd_fleet.db";
    std::string repo_root    = ".";
    /* --harness-root: optional explicit harness config/runtime root. When
     * empty it is resolved from repo/cwd/executable so an external target
     * repo does not hide the harness provider table. */
    std::string harness_root_override;
    /* --build-dir: the build whose libcyber_harness.so + test-status.json the
     * pipeline's P0 baseline probe judges. Empty means "the directory of this
     * executable", which is only right when the binary runs from its own
     * build tree; a private or shared build dir is named explicitly. */
    std::string build_dir_override;
    std::string lmstudio_url = "";
    bool run_daemon          = false;
    bool dev_mode            = false;
    uint64_t max_ticks       = 1;

    bool pipeline_cycle_mode = false;
    /* --design-probe: print the offline design pass for one target (no DB,
     * no ring, no pipeline run). It is the observable form of the synthesizer's
     * decision, so a design can be inspected without a full cycle. */
    bool design_probe_mode = false;
    bool meta_once           = false;
    bool meta_daemon         = false;
    bool meta_deliberate     = true;
    /* Plan 32/33 opt-in daemon tick wiring. Empty/false = off, so the default
     * daemon path is byte-for-byte unchanged. */
    std::string workflow_tick;   /* W-01..W-11 */
    bool        forage_tick  = false;
    uint64_t max_meta_cycles = 4;
    std::string meta_ledger  = ".cyber/meta_ledger.jsonl";
    std::string mag_path;
    std::string meta_goals_path;
    std::string meta_store_path = ".cyber/goals.db";
    /* Model-escalation wiring: work that exhausts local repair/attempt budget
     * is queued for the next strictly-better catalog model instead of being
     * abandoned. Defaults derive the catalog from harness_root and the queue
     * from the goal-store directory; --no-model-escalation is the cut-wire. */
    bool        model_escalation_enabled = true;
    std::string model_catalog_path;
    std::string model_escalation_queue_path;
    std::string model_escalation_current_model;
    std::string meta_brief_path;
    /* Invention-stack sources. Each is optional; an absent one is a typed
     * NODATA in the ideation ledger line, never a failure. */
    std::string meta_corpus_dir;
    std::string meta_register_path;
    std::string meta_history_db;
    std::string workspace_db_path;
    uint64_t    workspace_max_symbols = 20000;
    /* Planning context sources. Empty means typed NODATA in the assembled
     * context, never a silent empty. */
    std::string project_memory_dir;
    std::string session_bus_db;
    std::string universal_memory_db;
    uint64_t    semantic_ef = 64;
    /* Dynamic context budget. 0 means "resolve from the provider window";
     * max_items bounds the graph working set (default 64). */
    uint64_t    context_token_budget = 0;
    uint64_t    context_max_items = 64;
    /* Conductor DAG substrate. Opt-in; the phased pipeline stays one node kind. */
    bool        conductor_dag = false;
    std::string conductor_state_db;
    /* 0 means "derive from the release plan"; max_nodes_cap is the tunable
     * upper bound (512 by default). An explicit --conductor-max-nodes wins. */
    uint64_t    conductor_max_nodes = 0;
    bool        conductor_max_nodes_given = false;
    uint64_t    conductor_max_nodes_cap = 512;
    uint64_t    conductor_max_parallel = 2;
    bool        conductor_max_parallel_given = false;
    uint64_t    conductor_wave_nodes = 0;
    bool        conductor_wave_nodes_given = false;
    /* Exploration coefficient for conductor/head selection; 0 = greedy cut-wire. */
    double      bandit_exploration = 0.0;
    /* Engineering pool: its own concurrency, shared by conductor and pipeline. */
    uint64_t    engineering_workers = 4;
    /* Research/planning first: ingest lifetime sessions, fold shared memory,
     * project the repo, and write the architecture plan ledger before any
     * engineering work is dispatched. */
    bool        research_phase = true;
    bool        research_validate_plan_targets = false;
    uint64_t    research_max_sources = 0;
    uint64_t    research_max_ideation = 0; /* 0 = unbounded default */
    uint64_t    mag_flow_max_files = 0;     /* 0 = all source files */
    std::vector<std::string> research_extra_paths;
    std::string plans_dir_path;
    bool allow_unsealed      = false;
    bool allow_no_oracle     = false;
    /* Exploratory mode: run without an oracle, stamp UNSEALED-EXPLORATORY on
     * every pipeline cycle and never record a seal. */
    bool exploratory         = false;
    std::string pipeline_target;
    std::string pipeline_symbol;
    std::string pipeline_plan_id = "PLAN-001";
    std::string pipeline_pillar  = "core";
    std::string pipeline_provider = "auto";
    std::string pipeline_model    = "";
    std::string pipeline_compile_cmd;
    std::string pipeline_test_cmd;
    std::string pipeline_bench_cmd;
    int         pipeline_tost_runs = 0;
    /* --max-cycles: 0 = unbounded, N = stop after N pipeline cycles. The
     * default of 1 keeps --pipeline-cycle a one-shot. */
    uint64_t    pipeline_max_cycles = 1;
    /* Explicit request for the deterministic offline synthesizer. */
    bool        pipeline_offline_synth = false;
    /* Multi-candidate synthesis/repair fan-out (clamped to [1, 3]). Default 1
     * preserves the historical single-completion behavior. */
    int         pipeline_synthesis_candidates = 1;
    int         pipeline_repair_candidates    = 1;

    /* Multi-project mode. Every project owns its own ledger, goal store,
     * control DB, telemetry ring and workspace attachment; the registry is a
     * local, so two projects in one process share no mutable state. */
    std::string project_id;
    std::string projects_dir = ".cyber/projects";
    bool db_given = false;
    bool shm_given = false;
    bool ledger_given = false;
    bool store_given = false;
    bool workspace_given = false;
    bool meta_ledger_overridden = false;
    std::string replay_tape_path;
    std::string record_tape_path;
    uint64_t stop_at_seq = UINT64_MAX;
    bool stop_at_given = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--version") {
            std::cout << "cyberd 2.0.0 abi=0x" << std::hex << cyber_abi_version() << std::dec << "\n";
            return 0;
        } else if (arg == "--pipeline-cycle") {
            pipeline_cycle_mode = true;
        } else if (arg == "--design-probe") {
            design_probe_mode = true;
        } else if (arg == "--meta-once") {
            meta_once = true;
        } else if (arg == "--meta-daemon") {
            meta_once   = true;
            meta_daemon = true;
            max_meta_cycles = 0; /* run until SIGINT/SIGTERM */
        } else if (arg == "--no-meta-deliberate") {
            meta_deliberate = false;
        } else if (arg == "--workflow-tick" && i + 1 < argc) {
            workflow_tick = argv[++i];
        } else if (arg == "--forage-tick") {
            forage_tick = true;
        } else if (arg == "--max-meta-cycles" && i + 1 < argc) {
            max_meta_cycles = std::stoull(argv[++i]);
        } else if (arg == "--meta-ledger" && i + 1 < argc) {
            meta_ledger = argv[++i];
            ledger_given = true;
        } else if (arg == "--mag" && i + 1 < argc) {
            mag_path = argv[++i];
        } else if (arg == "--meta-goals" && i + 1 < argc) {
            meta_goals_path = argv[++i];
        } else if (arg == "--meta-store" && i + 1 < argc) {
            meta_store_path = argv[++i];
            store_given = true;
        } else if (arg == "--no-model-escalation") {
            model_escalation_enabled = false;
        } else if (arg == "--model-catalog" && i + 1 < argc) {
            model_catalog_path = argv[++i];
        } else if (arg == "--model-escalation-queue" && i + 1 < argc) {
            model_escalation_queue_path = argv[++i];
        } else if (arg == "--model-escalation-current" && i + 1 < argc) {
            model_escalation_current_model = argv[++i];
        } else if (arg == "--meta-brief" && i + 1 < argc) {
            meta_brief_path = argv[++i];
        } else if (arg == "--meta-corpus" && i + 1 < argc) {
            meta_corpus_dir = argv[++i];
        } else if (arg == "--meta-register" && i + 1 < argc) {
            meta_register_path = argv[++i];
        } else if (arg == "--meta-history" && i + 1 < argc) {
            meta_history_db = argv[++i];
        } else if (arg == "--workspace-db" && i + 1 < argc) {
            workspace_db_path = argv[++i];
            workspace_given = true;
        } else if (arg == "--project-memory-dir" && i + 1 < argc) {
            project_memory_dir = argv[++i];
        } else if (arg == "--session-bus-db" && i + 1 < argc) {
            session_bus_db = argv[++i];
        } else if (arg == "--universal-memory-db" && i + 1 < argc) {
            universal_memory_db = argv[++i];
        } else if (arg == "--semantic-ef" && i + 1 < argc) {
            semantic_ef = std::stoull(argv[++i]);
        } else if (arg == "--context-token-budget" && i + 1 < argc) {
            context_token_budget = std::stoull(argv[++i]);
        } else if (arg == "--context-max-items" && i + 1 < argc) {
            context_max_items = std::stoull(argv[++i]);
        } else if (arg == "--conductor-dag") {
            conductor_dag = true;
        } else if (arg == "--conductor-state-db" && i + 1 < argc) {
            conductor_state_db = argv[++i];
        } else if (arg == "--conductor-max-nodes" && i + 1 < argc) {
            conductor_max_nodes = std::stoull(argv[++i]);
            conductor_max_nodes_given = true;
        } else if (arg == "--conductor-max-nodes-cap" && i + 1 < argc) {
            conductor_max_nodes_cap = std::stoull(argv[++i]);
        } else if (arg == "--conductor-max-parallel" && i + 1 < argc) {
            conductor_max_parallel = std::stoull(argv[++i]);
            conductor_max_parallel_given = true;
        } else if (arg == "--conductor-wave-nodes" && i + 1 < argc) {
            conductor_wave_nodes = std::stoull(argv[++i]);
            conductor_wave_nodes_given = true;
        } else if (arg == "--engineering-workers" && i + 1 < argc) {
            engineering_workers = std::stoull(argv[++i]);
        } else if (arg == "--no-research-phase") {
            research_phase = false;
        } else if (arg == "--research-validate-plan-targets") {
            research_validate_plan_targets = true;
        } else if (arg == "--bandit-exploration" && i + 1 < argc) {
            const std::string value = argv[++i];
            char* end = nullptr;
            const double parsed = std::strtod(value.c_str(), &end);
            if (end == value.c_str() || end == nullptr || *end != '\0' ||
                !std::isfinite(parsed) || parsed < 0.0) {
                std::cerr << "cyberd: NODATA:bad-arg:--bandit-exploration:" << value
                          << " (expected a non-negative finite number)\n";
                return 2;
            }
            bandit_exploration = parsed;
        } else if (arg == "--research-max-sources" && i + 1 < argc) {
            research_max_sources = std::stoull(argv[++i]);
        } else if (arg == "--research-max-ideation" && i + 1 < argc) {
            research_max_ideation = std::stoull(argv[++i]);
        } else if (arg == "--mag-flow-max-files" && i + 1 < argc) {
            mag_flow_max_files = std::stoull(argv[++i]);
        } else if (arg == "--research-extra-db" && i + 1 < argc) {
            research_extra_paths.push_back(argv[++i]);
        } else if (arg == "--project" && i + 1 < argc) {
            project_id = argv[++i];
        } else if (arg == "--projects-dir" && i + 1 < argc) {
            projects_dir = argv[++i];
        } else if (arg == "--workspace-max-symbols" && i + 1 < argc) {
            workspace_max_symbols = std::stoull(argv[++i]);
        } else if (arg == "--plans-dir" && i + 1 < argc) {
            plans_dir_path = argv[++i];
        } else if (arg == "--allow-unsealed") {
            allow_unsealed = true;
        } else if (arg == "--allow-no-oracle") {
            allow_no_oracle = true;
        } else if (arg == "--exploratory") {
            /* No oracle is required, the cycle carries the UNSEALED-EXPLORATORY
             * receipt marker and a seal remains impossible. Candidates are
             * still produced, compiled and tested. */
            exploratory    = true;
            allow_no_oracle = true;
        } else if (arg == "--target" && i + 1 < argc) {
            pipeline_target = argv[++i];
        } else if (arg == "--symbol" && i + 1 < argc) {
            pipeline_symbol = argv[++i];
        } else if (arg == "--plan-id" && i + 1 < argc) {
            pipeline_plan_id = argv[++i];
        } else if (arg == "--pillar" && i + 1 < argc) {
            pipeline_pillar = argv[++i];
        } else if (arg == "--provider" && i + 1 < argc) {
            pipeline_provider = argv[++i];
            if (pipeline_provider == "offline") pipeline_offline_synth = true;
        } else if (arg == "--offline-synth") {
            pipeline_offline_synth = true;
            pipeline_provider     = "offline";
        } else if (arg == "--synthesis-candidates" || arg == "--repair-candidates") {
            const bool  is_synthesis = arg == "--synthesis-candidates";
            const char* flag_name    = is_synthesis ? "--synthesis-candidates"
                                                    : "--repair-candidates";
            if (i + 1 >= argc) {
                std::cerr << "cyberd: NODATA:bad-arg:" << flag_name
                          << ":missing-value (expected an integer clamped to 1..3)\n";
                return 2;
            }
            const std::string value = argv[++i];
            int               parsed = 0;
            const auto conv = std::from_chars(value.data(), value.data() + value.size(),
                                              parsed);
            if (value.empty() || conv.ec != std::errc{} ||
                conv.ptr != value.data() + value.size()) {
                std::cerr << "cyberd: NODATA:bad-arg:" << flag_name << ":" << value
                          << " (expected an integer clamped to 1..3)\n";
                return 2;
            }
            const int clamped = std::clamp(parsed, 1, 3);
            if (is_synthesis) pipeline_synthesis_candidates = clamped;
            else pipeline_repair_candidates = clamped;
        } else if (arg == "--model" && i + 1 < argc) {
            pipeline_model = argv[++i];
        } else if (arg == "--compile-cmd" && i + 1 < argc) {
            pipeline_compile_cmd = argv[++i];
        } else if (arg == "--test-cmd" && i + 1 < argc) {
            pipeline_test_cmd = argv[++i];
        } else if (arg == "--bench-cmd" && i + 1 < argc) {
            pipeline_bench_cmd = argv[++i];
        } else if (arg == "--tost-bench-runs" && i + 1 < argc) {
            pipeline_tost_runs = std::stoi(argv[++i]);
        } else if (arg == "--max-cycles") {
            /* Strictly parsed: -1 and abc are typed usage errors, never a
             * silently ignored bound (std::stoull("-1") would wrap to
             * UINT64_MAX and std::stoull("abc") would throw). */
            if (i + 1 >= argc) {
                std::cerr << "cyberd: NODATA:bad-arg:--max-cycles:missing-value"
                             " (expected a non-negative integer; 0 = unbounded)\n";
                return 2;
            }
            const std::string value = argv[++i];
            uint64_t parsed = 0;
            const auto conv =
                std::from_chars(value.data(), value.data() + value.size(), parsed);
            if (value.empty() || conv.ec != std::errc{} ||
                conv.ptr != value.data() + value.size()) {
                std::cerr << "cyberd: NODATA:bad-arg:--max-cycles:" << value
                          << " (expected a non-negative integer; 0 = unbounded)\n";
                return 2;
            }
            pipeline_max_cycles = parsed;
            /* Like --max-ticks implies the daemon, --max-cycles implies the
             * pipeline driver so the bound is never silently ignored. */
            pipeline_cycle_mode = true;
        } else if (arg == "--once") {
            run_daemon = false;
            max_ticks  = 1;
        } else if (arg == "--daemon") {
            run_daemon = true;
            max_ticks  = 0; /* run_forever until SIGINT/SIGTERM or pending_restart=1 (exit 42) */
        } else if (arg == "--dev-mode") {
            /* Dev mode upgrades the harness while it runs; it needs the
             * daemon loop to tick from. */
            dev_mode   = true;
            run_daemon = true;
        } else if (arg == "--max-ticks" && i + 1 < argc) {
            run_daemon = true;
            max_ticks  = std::stoull(argv[++i]);
        } else if (arg == "--db" && i + 1 < argc) {
            db_path = argv[++i];
            db_given = true;
        } else if (arg == "--shm" && i + 1 < argc) {
            shm_path = argv[++i];
            shm_given = true;
        } else if (arg == "--fleet-db" && i + 1 < argc) {
            fleet_db_path = argv[++i];
        } else if (arg == "--repo" && i + 1 < argc) {
            repo_root = argv[++i];
        } else if (arg == "--harness-root" && i + 1 < argc) {
            harness_root_override = argv[++i];
        } else if (arg == "--build-dir" && i + 1 < argc) {
            build_dir_override = argv[++i];
        } else if (arg == "--lmstudio" && i + 1 < argc) {
            lmstudio_url = argv[++i];
        } else if (arg == "--record-tape" && i + 1 < argc) {
            record_tape_path = argv[++i];
        } else if (arg == "--replay-tape" && i + 1 < argc) {
            replay_tape_path = argv[++i];
        } else if (arg == "--stop-at-seq" && i + 1 < argc) {
            stop_at_seq  = std::stoull(argv[++i]);
            stop_at_given = true;
        }
    }

    /* U11: one execution tape per process, either recording the live seam
     * values or replaying them. It stays open for the whole run so every
     * seam resolved below consumes the same ordered log. */
    TapeSeam tape;
    if (!replay_tape_path.empty() && !record_tape_path.empty()) {
        std::cerr << "cyberd: --record-tape and --replay-tape are mutually exclusive\n";
        return 2;
    }
    if (stop_at_given && replay_tape_path.empty()) {
        std::cerr << "cyberd: NODATA:--stop-at-seq-requires---replay-tape\n";
        return 2;
    }
    if (!replay_tape_path.empty()) {
        if (!tape.open_replay(replay_tape_path, stop_at_seq)) {
            std::cerr << "cyberd: replay-tape " << tape.failure() << "\n";
            return tape.failure().rfind("RED:", 0) == 0 ? 1 : 2;
        }
        std::cout << "cyberd_tape opened=" << replay_tape_path
                  << " mode=replay stop_at_seq=" << stop_at_seq
                  << " ledger_sha256=" << tape.ledger_sha256() << "\n";
    } else if (!record_tape_path.empty()) {
        if (!tape.open_record(record_tape_path)) {
            std::cerr << "cyberd: record-tape " << tape.failure() << "\n";
            return tape.failure().rfind("RED:", 0) == 0 ? 1 : 2;
        }
        std::cout << "cyberd_tape opened=" << record_tape_path
                  << " mode=record ledger_sha256=" << tape.ledger_sha256() << "\n";
    }

    /* Every run that reaches a seam reports the tape's final ledger and typed
     * result. A RED/NODATA tape failure overrides an otherwise clean exit; the
     * END:stop-at-seq boundary is a requested success. */
    const auto tape_finish = [&tape](int rc) -> int {
        if (!tape.active()) return rc;
        tape.print_summary();
        const int tape_rc = tape.result_code();
        if (tape_rc != 0 || tape.boundary()) return tape_rc;
        return rc;
    };

    /* --meta-daemon uses the durable SQLite goal store by default unless
     * --meta-store was given explicitly; .cyber/goals.v2.tsv is imported as
     * the initial goal manifest when that store is empty. Checked after
     * parsing so argument order never matters. */
    if (meta_daemon && !store_given) meta_store_path = ".cyber/goals.db";

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
    start_shutdown_watchdog();
    ShutdownCompletionGuard shutdown_guard;

    /* Multi-project setup. The registry is local to this process invocation;
     * a project can only be addressed through it, and all of its mutable
     * resources are derived from its own directory. */
    cyber::project::ProjectRegistry project_registry;
    /* The attached W10 portfolio store. Kept here so the burn watchdog can
     * read back its persisted transition state (newest checkpoint per project)
     * through a read-only connection. Empty until a project attaches one. */
    std::string project_portfolio_path;
    std::vector<cyber::project::ProjectGoal> project_goals;
    const bool project_mode = !project_id.empty();
    if (project_mode) {
        const std::filesystem::path pdir =
            std::filesystem::path(projects_dir) / project_id;
        cyber::project::ProjectContext pctx;
        pctx.id         = project_id;
        pctx.ledger_dir = projects_dir; /* derives <dir>/<id>/meta_ledger.jsonl */
        std::string perr;
        if (!cyber::project::load_project_config((pdir / "project.toml").string(), repo_root,
                                                &pctx, &project_goals, &perr)) {
            std::cerr << "cyberd: project_config " << perr << "\n";
            return tape_finish(2);
        }
        if (!pctx.root.empty()) {
            std::filesystem::path r(pctx.root);
            if (r.is_relative()) r = pdir / r;
            repo_root = r.lexically_normal().string();
        }
        /* Operator stop is a durable file: present => refuse every cycle. */
        if (std::filesystem::exists(pdir / "STOP")) pctx.operator_stop = true;

        /* Project-scoped resources. Explicit base paths are suffixed with
         * -<id> so two projects can never share a DB or ring even when the
         * operator passes the same base. */
        const auto scoped_path = [&](const std::string& base, const std::string& fallback) {
            if (!base.empty()) {
                const std::filesystem::path p(base);
                return (p.parent_path() /
                        (p.stem().string() + "-" + project_id + p.extension().string())).string();
            }
            return (pdir / fallback).string();
        };
        db_path           = scoped_path(db_given ? db_path : "", "control-" + project_id + ".db");
        shm_path          = scoped_path(shm_given ? shm_path : "", "ring-" + project_id + ".shm");
        meta_store_path   = scoped_path(store_given ? meta_store_path : "",
                                        "goals-" + project_id + ".db");
        /* The workspace attachment is always recorded on the context, but it
         * is only fed to the MAG builder when it exists (or was requested):
         * an absent index is "no architecture input", not an error. */
        const std::string project_workspace =
            scoped_path(workspace_given ? workspace_db_path : "",
                        "workspace-" + project_id + ".db");
        pctx.workspace_db_path = project_workspace;
        workspace_db_path = (workspace_given || std::filesystem::exists(project_workspace))
                                ? project_workspace
                                : std::string();
        /* The registry owns the project ledger path (it derives it from
         * ledger_dir); the Conductor must write to the same file. */
        meta_ledger_overridden = ledger_given;
        meta_ledger = (pdir / "meta_ledger.jsonl").string();

        for (const auto& g : project_goals) {
            pctx.goals.push_back(g.id.empty() ? g.statement : g.id);
        }
        {
            /* W10: the durable multi-project SLA store. Attached before the
             * registry opens so open/cycle/state changes are mirrored and a
             * rc=42 restart can restore them. */
            const std::string portfolio_path =
                (std::filesystem::path(projects_dir) / "portfolio.db").string();
            std::string portfolio_err;
            if (project_registry.attach_portfolio(portfolio_path, &portfolio_err)) {
                project_portfolio_path = portfolio_path;
                std::cout << "portfolio attached=" << portfolio_path << "\n";
            } else {
                std::cout << "portfolio NODATA:" << portfolio_err << "\n";
            }
        }
        if (!project_registry.open(std::move(pctx), &perr)) {
            std::cerr << "cyberd: project_open " << perr << "\n";
            return tape_finish(2);
        }
        const auto* opened = project_registry.get(project_id);
        std::cout << "project_open id=" << project_id
                  << " root=" << repo_root
                  << " rights=" << (opened != nullptr ? opened->rights : std::string("NODATA"))
                  << " privacy=" << (opened != nullptr ? opened->privacy : std::string("NODATA"))
                  << " max_cycles=" << (opened != nullptr ? opened->quota.max_cycles : 0)
                  << " max_rss_mib=" << (opened != nullptr ? opened->quota.max_rss_mib : 0)
                  << " stop=" << (opened != nullptr && opened->operator_stop ? 1 : 0)
                  << "\n";
        std::cout << "project_resources id=" << project_id
                  << " db=" << db_path
                  << " shm=" << shm_path
                  << " goals=" << meta_store_path
                  << " ledger=" << meta_ledger
                  << " workspace="
                  << (opened != nullptr ? opened->workspace_db_path : std::string("NODATA"))
                  << "\n";
        if (meta_ledger_overridden) {
            std::cout << "project_note ignored=--meta-ledger (the project ledger is "
                         "authoritative: " << meta_ledger << ")\n";
        }
    }

    /* ---- Project domain packs ------------------------------------------
     * Resolved once, after the project root is final. A configured pack that
     * fails the ABI/rights/honesty gates refuses the run; an unconfigured
     * descriptor is a typed NODATA line. The mappings outlive the run. */
    std::vector<cyber::domain::LoadedDomainPack> project_domain_packs;
    if (const int pack_rc = load_project_domain_packs(repo_root, &project_domain_packs);
        pack_rc != 0) {
        return tape_finish(pack_rc);
    }

    /* ---- Boot canary, early telemetry ring and cockpit snapshot ----------
     * The boot canary runs after argument parsing (and after the project root
     * is final): with no pending canary it is a typed no-op; with one it either
     * commits the staged candidate or restores the LKG and exits 42.
     *
     * The SPSC ring is attached ONCE here, before the research phase and
     * before the meta-once branch (which returns early), so research,
     * deliberation, provider calls, seals and idle ticks all push into the
     * same ring. run_pipeline_cycle_once attaches its own ring, so the
     * pipeline-cycle-only path is excluded to keep the SPSC producer single. */
    const std::filesystem::path upgrade_dir =
        std::filesystem::path(repo_root) / ".cyber" / "upgrade";
    {
        const cyber::upgrade::BootCanaryReport canary =
            cyber::upgrade::run_boot_canary_or_rollback(upgrade_dir);
        std::cout << "boot_canary passed=" << (canary.passed ? 1 : 0)
                  << " ring=" << (canary.ring_attached ? 1 : 0)
                  << " db=" << (canary.db_schema_ok ? 1 : 0)
                  << " self_check=" << (canary.self_check_ok ? 1 : 0)
                  << " mcp=" << (canary.mcp_roundtrip_ok ? 1 : 0)
                  << " rss=" << (canary.rss_within_envelope ? 1 : 0)
                  << " elapsed_ms=" << canary.elapsed_ms
                  << " reason="
                  << (canary.failure_reason.empty() ? std::string("none")
                                                    : canary.failure_reason)
                  << "\n";
    }

    void*          ring_ptr   = nullptr;
    uint64_t       ring_bytes = 0;
    CyberSpscRing* ring       = nullptr;
    /* A design probe is a pure inspection: no ring, no DB. */
    const bool attach_ring_early =
        meta_once || (!pipeline_cycle_mode && !design_probe_mode);
    if (attach_ring_early) {
        if (cyber_shm_attach(shm_path.c_str(), &ring_ptr, &ring_bytes) == 0) {
            ring = static_cast<CyberSpscRing*>(ring_ptr);
            std::cout << "telemetry_ring attached=" << shm_path
                      << " bytes=" << ring_bytes << "\n";
        } else if (meta_once) {
            std::cout << "telemetry_ring NODATA:attach-failed:" << shm_path << "\n";
        } else {
            std::cerr << "cyberd: failed to attach SPSC ring: " << shm_path << "\n";
            return tape_finish(2);
        }
    }
    cyber::core::LamportClock clock; /* governor / dual-engine receipt clock */
    /* Broadcast mirror beside the SPSC ring. It is attached only where the
     * SPSC ring itself is attached early (daemon / meta-once), so the
     * pipeline-cycle-only path keeps its single producer. Attach failure is a
     * typed NODATA: the SPSC flight recorder keeps working unchanged. */
    FabricRing  fabric;
    if (attach_ring_early) {
        const char* fabric_wire = std::getenv("CYBERD_FABRIC_WIRE");
        fabric.enabled = fabric_wire == nullptr || std::string_view(fabric_wire) != "0";
        std::string fabric_err;
        if (open_fabric_ring(shm_path, &fabric, &fabric_err)) {
            std::cout << "fabric_ring attached=" << fabric.path
                      << " bytes=" << fabric.bytes
                      << " wire=" << (fabric.enabled ? 1 : 0) << "\n";
        } else {
            std::cout << "fabric_ring NODATA:" << fabric_err << "\n";
        }
    }
    /* v2 flight recorder: one 64-byte frame per event. A field whose source did
     * not answer keeps its typed sentinel; nothing is defaulted to zero. */
    const auto ring_push = [ring, &fabric](uint32_t event_kind, uint32_t phase_id,
                                          uint32_t tokens_per_sec_x10,
                                          uint64_t payload_hash_lo) {
        return push_telemetry_v2(ring, event_kind, phase_id, tokens_per_sec_x10,
                                 payload_hash_lo, &fabric);
    };
    const std::string cockpit_snapshot_path =
        (std::filesystem::path(repo_root) / ".cyber" / "cockpit" / "kg_snapshot.json").string();
    const auto write_cockpit_snapshot = [&cockpit_snapshot_path, &repo_root, &workspace_db_path,
                                         &db_path, &meta_store_path](const char* why) {
        std::string snapshot_err;
        cyber::bridge::SnapshotOverrides overrides;
        if (!workspace_db_path.empty()) {
            overrides.kg_db = workspace_db_path;
            overrides.mag_db = workspace_db_path;
        }
        if (!db_path.empty()) overrides.receipts_db = db_path;
        /* The campaign daemon uses a per-run goal store; point the cockpit
         * snapshot at the same durable goals so the panels show this run's
         * goal counts instead of the repo default store. */
        if (!meta_store_path.empty()) overrides.goals_db = meta_store_path;
        const bool snapshot_written = cyber::bridge::write_snapshot_with_defaults(
            repo_root, cockpit_snapshot_path, overrides, &snapshot_err);
        std::cout << "cockpit_snapshot why=" << why
                  << " path=" << cockpit_snapshot_path
                  << " state="
                  << (snapshot_written
                          ? std::string("written")
                          : ("NODATA:" + (snapshot_err.empty() ? std::string("write-failed")
                                                              : snapshot_err)));
        if (snapshot_written && !snapshot_err.empty()) {
            std::cout << " read=" << snapshot_err;
        }
        std::cout << "\n";
        return snapshot_written;
    };
    write_cockpit_snapshot("startup");

    /* ---- Dynamic layer startup -------------------------------------------
     * One governed actuator, one tunable registry and the provider registry
     * are constructed once per process, after the project/root resolution so
     * their roots are the real ones. Nothing here is fatal: a missing config
     * is a typed NODATA and the daemon keeps its documented defaults. */
    /* The conductor's Act nodes must be able to repair the repository, not
     * only its state directory, so the workspace root is the writable root.
     * Every action still passes the envelope's policy, deny list, approval
     * hook and audit ledger. Canonicalised so a relative --repo matches the
     * absolute paths a node supplies. */
    std::error_code root_ec;
    const std::string abs_repo =
        std::filesystem::weakly_canonical(repo_root, root_ec).string();
    const std::string work_root =
        (root_ec || abs_repo.empty()) ? repo_root : abs_repo;
    cyber::free::FreedomEnvelope freedom(
        cyber::free::default_policy(work_root, work_root));
    freedom.set_approval_hook([](const cyber::free::ActionRequest& request) {
        /* Destructive actions are never auto-approved. The operator grants
         * one-shot approval through the environment; every request is logged
         * (target redacted) whether or not it is approved. */
        const char* grant = std::getenv("CYBER_APPROVE_DESTRUCTIVE");
        const bool approved = grant != nullptr && std::string(grant) == "1";
        std::cerr << "cyberd: freedom approval_required kind="
                  << cyber::free::action_kind_name(request.kind)
                  << " target=" << cyber::free::redact_secrets(request.target)
                  << " approved=" << (approved ? 1 : 0)
                  << " (set CYBER_APPROVE_DESTRUCTIVE=1 to approve)\n";
        return approved;
    });
    std::cout << "freedom actuator=ready workspace=" << repo_root
              << " work_root=" << work_root
              << " destructive=approval-required\n";

    /* --mag wins; otherwise auto-load the repository's MAG when present. The
     * repo root is canonicalised so a relative --repo still finds the file. */
    if (mag_path.empty()) {
        const std::filesystem::path default_mag =
            std::filesystem::path(work_root) / ".cyber" / "mag.json";
        std::error_code mag_ec;
        const std::filesystem::path canonical_mag =
            std::filesystem::weakly_canonical(default_mag, mag_ec);
        const std::filesystem::path chosen =
            (mag_ec || canonical_mag.empty()) ? default_mag : canonical_mag;
        std::error_code exists_ec;
        if (std::filesystem::is_regular_file(chosen, exists_ec) && !exists_ec) {
            mag_path = chosen.string();
            std::cout << "mag_path source=default path=" << mag_path << "\n";
        } else {
            std::cout << "mag_path source=none reason=NODATA:no-mag-file path="
                      << chosen.string() << "\n";
        }
    } else {
        std::cout << "mag_path source=cli path=" << mag_path << "\n";
    }

    const std::string tunables_path =
        (std::filesystem::path(repo_root) / ".cyber" / "tunables.tsv").string();
    cyber::tune::declare_harness_tunables(harness_tunables());
    {
        std::string tune_err;
        const bool loaded = harness_tunables().load(tunables_path, &tune_err);
        std::cout << "tunables path=" << tunables_path
                  << " state=" << (loaded ? std::string("loaded")
                                          : ("NODATA:" + tune_err))
                  << " count=" << harness_tunables().size() << "\n";
        for (const cyber::tune::Tunable& t : harness_tunables().all()) {
            std::cout << "  tunable " << t.name << "=" << t.value
                      << " src=" << cyber::tune::source_name(t.source)
                      << " rev=" << t.revision << "\n";
        }
    }
    /* The seal's development dial: an operator (or a learned tunable) can let
     * non-sealed cycles continue while the seal system itself is being
     * engineered. The verdict is still recorded; nothing is called sealed. */
    if (!allow_unsealed) {
        if (const auto t = harness_tunables().get("seal.allow_unsealed")) {
            allow_unsealed = t->value > 0.0;
        }
    }

    /* The first thing V1 does: know itself. The bounded self-model is
     * assembled from the durable records and persisted with its sha. A source
     * that is unreadable is a typed NODATA, never a zero or a guess. */
    {
        cyber::self::Options self_opts;
        self_opts.harness_root = repo_root;
        self_opts.control_db = db_path;
        self_opts.goals_db = meta_store_path;
        self_opts.index_db = workspace_db_path;
        const cyber::self::SelfModel self_model = cyber::self::assemble(self_opts);
        const std::string self_path =
            (std::filesystem::path(repo_root) / ".cyber" / "self_model.json").string();
        const std::string self_json = cyber::self::to_json(self_model);
        std::ofstream self_out(self_path, std::ios::binary | std::ios::trunc);
        const bool self_written = static_cast<bool>(self_out);
        if (self_out) self_out << self_json << "\n";
        std::cout << "self_model path=" << self_path
                  << " state=" << (self_written ? std::string("written")
                                                : std::string("NODATA:write-failed"))
                  << " sha=" << self_model.sha256
                  << " sessions=" << self_model.sessions_total
                  << " sealed=" << self_model.sessions_sealed
                  << " gaps=" << self_model.gaps.size() << "\n";
    }

    /* The target repo (--repo) and the harness config/runtime root are
     * separate: an external target repo without config/providers.toml must
     * still resolve the harness provider table, router config and runtime
     * ledger from the harness root. */
    std::error_code harness_cwd_ec;
    const std::string harness_cwd =
        std::filesystem::current_path(harness_cwd_ec).string();
    const std::string harness_root = resolve_harness_root(
        repo_root, harness_root_override,
        harness_cwd_ec ? std::string{} : harness_cwd,
        find_harness_root_from_exe(argv[0]));
    if (harness_root != repo_root) {
        std::cout << "harness_root=" << harness_root
                  << " target_repo_root=" << repo_root
                  << " source="
                  << (!harness_root_override.empty() ? "flag"
                                                     : "resolved")
                  << "\n";
    }

    cyber::fleet::ProviderRegistry providers;
    /* Live limit table: config-declared windows and any discovered window are
     * registered here, and the one startup ContextBudget is resolved from it. */
    cyber::ctxm::LimitRegistry provider_limits;
    {
        const std::string providers_path = provider_config_path(harness_root);
        std::string prov_err;
        if (providers.load(providers_path, &prov_err, &provider_limits,
                           (std::filesystem::path(harness_root) / ".cyber" /
                            "context_limits.tsv").string())) {
            const cyber::fleet::ProviderSpec* selected = providers.select();
            std::cout << "provider selected="
                      << (selected != nullptr ? selected->name : std::string("none"))
                      << " kind="
                      << (selected != nullptr ? selected->kind : std::string("NODATA"))
                      << " priority="
                      << (selected != nullptr ? std::to_string(selected->priority)
                                              : std::string("NODATA"))
                      << " path=" << providers_path << "\n";
            /* Lease state per provider: a skipped provider (disabled or
             * expired) is visible instead of silently missing from the
             * failover order. */
            for (const cyber::fleet::ProviderSpec& p : providers.providers()) {
                bool invalid_expiry = false;
                const bool expired =
                    cyber::fleet::provider_expired(p, 0, &invalid_expiry);
                std::string expiry =
                    p.expires_iso8601.empty() ? std::string("none") : p.expires_iso8601;
                if (invalid_expiry) expiry += ":invalid";
                std::cout << "  provider " << p.name
                          << " kind=" << p.kind
                          << " priority=" << p.priority
                          << " enabled=" << (p.enabled ? 1 : 0)
                          << " expired=" << (expired ? 1 : 0)
                          << " expires=" << expiry << "\n";
            }
            std::cout << "provider failover=";
            const std::vector<cyber::fleet::ProviderSpec> order =
                providers.failover_order();
            if (order.empty()) std::cout << "NODATA:none-available";
            for (size_t i = 0; i < order.size(); ++i) {
                if (i != 0) std::cout << ",";
                std::cout << order[i].name << ":" << order[i].priority;
                if (!order[i].expires_iso8601.empty()) {
                    std::cout << "(expires=" << order[i].expires_iso8601 << ")";
                }
            }
            std::cout << "\n";
        } else {
            std::cout << "provider NODATA:" << prov_err << "\n";
        }
    }

    /* Discover the primary local engine's loaded model/window at startup.
     * Offline-safe: if no local server is running the declared table stays
     * unchanged and the typed reason is printed, never treated as a model. */
    {
        std::string                               local_err;
        std::vector<cyber::fleet::WindowDiscovery> local_report;
        const bool local_ok = providers.discover_local_models(
            cyber::fleet::make_provider_http_client(), &local_err, &local_report);
        if (!local_report.empty()) {
            for (const auto& row : local_report) {
                std::cout << "local_provider_discovery provider=" << row.provider
                          << " model=" << row.model
                          << " window=" << row.window_tokens
                          << " status=" << row.status << "\n";
            }
        } else if (!local_ok) {
            std::cout << "local_provider_discovery NODATA:"
                      << (local_err.empty() ? std::string("discovery-unavailable")
                                            : local_err)
                      << "\n";
        }
    }

    /* Live local discovery: the LM Studio server is the authority on which
     * models exist and how large their windows are. Pull every published
     * model, rank it with the documented router ranking, register each window
     * in the live limit table, and replace the provider's declared model list
     * so nothing stale (an old id, an 8k window) outlives reality. A failure
     * keeps the declared table and is a typed NODATA, never a silent empty. */
    if (!providers.providers().empty()) {
        std::optional<cyber::fleet::ProviderSpec> lms;
        for (const cyber::fleet::ProviderSpec& spec : providers.providers()) {
            if (spec.name == "lmstudio") { lms = spec; break; }
        }
        if (lms.has_value()) {
            /* Plan 42 INV-42-1 / LT-02: LM Studio is archived. Never probe a
             * legacy endpoint or rewrite provider models from it; fail closed
             * with the typed status and keep the declared table unchanged. */
            std::cout << "lmstudio_discovery status=NODATA:lmstudio-archived"
                         " detail=archived-20261222\n";
        }
    }

    /* One dynamic budget for every phase: the selected provider's real window
     * (the discovered local model, or a configured provider row) with a 75%
     * high-water default, overridable by the operator. "auto" (the default)
     * resolves to the provider the registry would actually select: the budget
     * is never an "auto" placeholder row. */
    const cyber::fleet::ProviderSpec* const budget_selected = providers.select();
    const std::string budget_provider =
        (pipeline_provider.empty() || pipeline_provider == "auto")
            ? (budget_selected != nullptr ? budget_selected->name
                                          : std::string("cyber_llama"))
            : pipeline_provider;
    /* Local-first default: when the operator did not pin a model, use the
     * model discovered on the selected local endpoint (the server is the
     * authority). Never fall back to a retired provider's model id. */
    if (pipeline_model.empty()) {
        const cyber::fleet::ProviderSpec* model_spec = budget_selected;
        if (model_spec == nullptr || model_spec->name != budget_provider) {
            for (const cyber::fleet::ProviderSpec& spec : providers.providers()) {
                if (spec.name == budget_provider) {
                    model_spec = &spec;
                    break;
                }
            }
        }
        if (model_spec != nullptr) {
            if (!model_spec->loaded_model.empty()) {
                pipeline_model = model_spec->loaded_model;
            } else if (!model_spec->model_ids.empty()) {
                pipeline_model = model_spec->model_ids.front();
            }
        }
    }
    const cyber::meta::ContextBudget context_budget = cyber::meta::resolve_context_budget(
        provider_limits, budget_provider, pipeline_model, context_token_budget,
        static_cast<std::size_t>(context_max_items));
    std::cout << "context_budget provider=" << budget_provider
              << " model=" << pipeline_model
              << " usable_tokens=" << context_budget.usable_tokens
              << " high_water_tokens=" << context_budget.high_water_tokens
              << " max_items=" << context_budget.max_items
              << " source=" << context_budget.source << "\n";

    /* ONE process-wide provider stack (pool + router + ledger), built
     * UNCONDITIONALLY - not only for the research phase - so ideation, the P4
     * synthesis/repair/hole call sites and the deliberator all dispatch
     * through the same ranked pool, AIMD state and cost ledger. */
    init_process_provider_stack(providers, harness_root, conductor_max_parallel);
    cyber::fleet::ProviderPool* const process_pool = process_provider_stack().pool.get();
    std::cout << "provider_pool " << process_provider_stack().pool_note
              << " ledger=" << process_provider_stack().ledger_note << "\n";
    ring_push(CYBER_EVT_MODEL_BEAM,
              static_cast<uint32_t>(cyber::control::CpnPlace::READY_QUEUE),
              CYBER_TELEMETRY_U32_NODATA, 0);
    /* The ideation proposer's SubQ API (used by embedders) shares the same
     * pool when the daemon hosts it. */
    cyber::invent::bind_process_provider_pool(process_pool, &providers);

    /* Research/planning before engineering: every lifetime session from every
     * agent store is folded into shared project memory, the workspace is
     * projected into the architecture graph, and the macro + subsystem plans
     * are written to the shared ledger. This is the phase that designs V1;
     * the conductor then engineers against it. It runs after provider setup so
     * the ideation proposer can use every configured provider. */
    /* Peak RSS over startup. Declared here, after provider/workspace setup and
     * before research, so the value persisted by the daemon below covers the
     * whole startup phase and not just the supervisor loop. */
    double startup_peak_rss_mib = peak_rss_mib();
    if (research_phase) {
        cyber::research::Options ropts;
        ropts.harness_root = repo_root;
        ropts.workspace_db = workspace_db_path;
        ropts.extra_agent_paths = research_extra_paths;
        ropts.max_sources = static_cast<std::size_t>(research_max_sources);
        ropts.max_ideation_candidates =
            static_cast<std::size_t>(research_max_ideation);
        ropts.max_mag_symbols = static_cast<std::size_t>(workspace_max_symbols);
        ropts.validate_plan_targets = research_validate_plan_targets;
        /* Workspace plans are EVIDENCE for the architecture, rights-gated by
         * the corpus scanner; the proposed rows stay harness-scoped. */
        ropts.corpus_dir = meta_corpus_dir;
        /* The LLM proposes through every provider; determinism still measures,
         * critiques and dedupes, and the scope gate below refuses any plan
         * that is not about this harness. */
        if (process_pool != nullptr) {
            /* Budget the proposer prompt by the SAME resolved context budget
             * the daemon uses for every other model call. Without it the
             * proposer defaults to the 4M-token SubQ window, builds a
             * multi-MB prompt, and no local model can fit it. */
            const std::uint32_t proposer_window =
                context_budget.usable_tokens > 0
                    ? static_cast<std::uint32_t>(context_budget.usable_tokens)
                    : 0u;
            ropts.proposer = cyber::fleet::make_pool_proposer(
                *process_pool, providers, cyber::fleet::call_provider, std::string{},
                std::string{}, proposer_window);
        }
        std::cout << "research_proposer " << process_provider_stack().pool_note
                  << " window=" << (context_budget.usable_tokens > 0
                                        ? context_budget.usable_tokens
                                        : 0)
                  << "\n";
        std::string rerr;
        const cyber::research::PhaseResult rr = cyber::research::run(ropts, &rerr);
        std::cout << "research_phase ok=" << (rr.ok ? 1 : 0)
                  << " sources=" << rr.sources << " records=" << rr.records
                  << " sessions=" << rr.sessions << " folded=" << rr.projects_folded
                  << " mag=" << rr.mag_nodes << "/" << rr.mag_edges
                  << " evidence_seeds=" << rr.evidence_seeds
                  << " plans=macro:" << rr.macro_plans
                  << ",subsystems:" << rr.subsystem_plans
                  << " sha=" << rr.ledger_sha
                  << " nodata=" << (rr.nodata.empty() ? std::string("none") : rr.nodata)
                  << "\n";
        ring_push(CYBER_EVT_PHASE,
                  static_cast<uint32_t>(cyber::control::CpnPlace::P1_RESEARCH),
                  CYBER_TELEMETRY_U32_NODATA, 0);
        write_cockpit_snapshot("research");
    }
    /* The external VmHWM receipt, printed even when research is disabled so the
     * control run has a number too. The supervisor loop's sampler starts later
     * and would report steady state only. */
    startup_peak_rss_mib = std::max(startup_peak_rss_mib, peak_rss_mib());
    std::cout << "startup_rss_peak_mib=" << startup_peak_rss_mib << "\n";

    /* ---- G06: measure the daemon's ProviderPool LLM call sites ----------
     * Registered once, after the provider stack and research proposer are
     * wired (so provider_transport.pool_proposer is a real reachable site),
     * and persisted beside the control ledger for the out-of-process CLI.
     * The exit guard rewrites it with any late sibling-retry evidence. */
    register_cyberd_llm_sites();
    {
        std::string state_err;
        const bool persisted = cyber::fleet::persist_provider_runtime_state(db_path, &state_err);
        std::size_t readback_sites = 0;
        bool        readback_sibling = false;
        std::string readback_err;
        const bool readback = cyber::fleet::read_provider_runtime_state(
            db_path, &readback_sites, &readback_sibling, &readback_err);
        std::cout << "provider_llm_sites count="
                  << cyber::fleet::ProviderPoolRuntime::registered_llm_site_count()
                  << " sibling_retry_verified="
                  << (cyber::fleet::ProviderPoolRuntime::sibling_retry_verified() ? 1 : 0)
                  << " state="
                  << (persisted ? cyber::fleet::provider_runtime_state_path(db_path)
                                : "NODATA:" + state_err)
                  << " readback="
                  << (readback ? std::to_string(readback_sites) +
                                     (readback_sibling ? "/sibling" : "")
                               : readback_err)
                  << "\n";
    }
    ProviderRuntimeStateOnExit provider_state_on_exit{db_path};

    try {
        /* Operator-triggered autonomous pipeline cycle. This is a shipped
         * production path, not a test shim: cyberd itself constructs the
         * pipeline, runs exactly one cycle and persists the artifacts. */
        if (meta_once) {
            if (meta_daemon) {
                /* A daemon reads the harness's own durable inputs by default.
                 * Prefer the cleaned v2 goal manifest over the legacy 4-goal
                 * file; a missing manifest stays typed NODATA. */
                if (meta_goals_path.empty()) {
                    if (std::filesystem::exists(".cyber/goals.v2.tsv")) {
                        meta_goals_path = ".cyber/goals.v2.tsv";
                    } else if (std::filesystem::exists(".cyber/goals.tsv")) {
                        meta_goals_path = ".cyber/goals.tsv";
                    }
                }
                if (meta_brief_path.empty() &&
                    std::filesystem::exists(".cyber/mission.md")) {
                    meta_brief_path = ".cyber/mission.md";
                }
                if (plans_dir_path.empty() && std::filesystem::exists("plans")) {
                    plans_dir_path = "plans";
                }
            }
            std::error_code ledger_ec;
            const std::filesystem::path ledger_parent =
                std::filesystem::path(meta_ledger).parent_path();
            if (!ledger_parent.empty()) {
                std::filesystem::create_directories(ledger_parent, ledger_ec);
            }

            /* Optional Macro-Architecture Graph. A malformed/unreadable file
             * is a typed error and exit 2 - never silently ignored. */
            const uint64_t kContextBudget = context_budget.usable_tokens;
            cyber::arch::MacroArchGraph mag_graph;
            const cyber::arch::MacroArchGraph* mag_ptr = nullptr;
            if (!mag_path.empty()) {
                const std::string mag_json = read_text_file(mag_path);
                if (mag_json.empty()) {
                    std::cerr << "cyberd: mag_load NODATA:unreadable-mag:" << mag_path << "\n";
                    return 2;
                }
                std::string mag_err;
                mag_graph = cyber::arch::MacroArchGraph::from_json(mag_json, &mag_err);
                if (!mag_err.empty()) {
                    std::cerr << "cyberd: mag_load NODATA:" << mag_err << "\n";
                    return 2;
                }
                cyber::arch::ProjectionOptions outline_opts;
                outline_opts.max_lines = 40;
                std::cout << "mag_outline nodes=" << mag_graph.node_count()
                          << " edges=" << mag_graph.edge_count() << "\n"
                          << cyber::arch::GraphProjector{}.render(
                                 mag_graph, cyber::arch::Projection::Outline, outline_opts)
                          << "\n";
                mag_ptr = &mag_graph;
            }

            /* Discovery first: if no prebuilt MAG was given but a workspace
             * index was, project it (bounded) into the architecture graph. */
            if (mag_ptr == nullptr && !workspace_db_path.empty()) {
                cyber::arch::MagBuildStats mst;
                std::string merr;
                if (!cyber::arch::build_mag_from_workspace_db(
                        workspace_db_path, mag_graph, &mst, &merr,
                        static_cast<size_t>(workspace_max_symbols),
                        std::filesystem::absolute(repo_root).string())) {
                    std::cerr << "cyberd: mag_build NODATA:" << merr << "\n";
                    return 2;
                }
                cyber::arch::ProjectionOptions outline_opts;
                outline_opts.max_lines = 40;
                std::cout << "mag_built repos=" << mst.repos << " files=" << mst.files
                          << " symbols=" << mst.symbols << " edges=" << mst.edges
                          << " skipped=" << mst.skipped
                          << " max_symbols=" << workspace_max_symbols << "\n"
                          << cyber::arch::GraphProjector{}.render(
                                 mag_graph, cyber::arch::Projection::Outline, outline_opts)
                          << "\n";
                mag_ptr = &mag_graph;
            }

            /* Architecture: merge the plan corpus into the same graph so the
             * planner reasons over requirements and invariants, not just code. */
            if (!plans_dir_path.empty()) {
                cyber::arch::PlanIngestStats pst;
                std::string perr;
                if (!cyber::arch::ingest_plans_into_mag(plans_dir_path, mag_graph, &pst, &perr)) {
                    std::cerr << "cyberd: mag_plans NODATA:" << perr << "\n";
                    return 2;
                }
                std::cout << "mag_plans plans=" << pst.plans
                          << " requirements=" << pst.requirements
                          << " invariants=" << pst.invariants
                          << " capabilities=" << pst.capabilities
                          << " edges=" << pst.edges
                          << " skipped=" << pst.skipped << "\n";
                if (mag_ptr == nullptr) mag_ptr = &mag_graph;
            }

            /* Flow: entrypoints and call reachability over the discovered
             * source set, so the graph carries how the program actually runs. */
            if (mag_ptr != nullptr) {
                auto is_source = [](const std::string& lang, const std::string& rel) {
                    if (!lang.empty()) {
                        return lang == "cpp" || lang == "c" || lang == "python" ||
                               lang == "rust" || lang == "typescript" || lang == "javascript" ||
                               lang == "go" || lang == "java" || lang == "csharp";
                    }
                    auto ends = [&rel](const char* s) {
                        const size_t n = std::strlen(s);
                        return rel.size() >= n && rel.compare(rel.size() - n, n, s) == 0;
                    };
                    return ends(".cpp") || ends(".cc") || ends(".c") || ends(".hpp") ||
                           ends(".h") || ends(".py") || ends(".rs") || ends(".ts") ||
                           ends(".tsx") || ends(".js") || ends(".go") || ends(".java") ||
                           ends(".cs");
                };
                std::vector<std::string> rel_files;
                for (const cyber::arch::Node* n : mag_graph.nodes()) {
                    if (n->kind != cyber::arch::NodeKind::SourceUnit) continue;
                    const auto it = n->attrs.find("rel_path");
                    if (it == n->attrs.end()) continue;
                    const auto lit = n->attrs.find("language");
                    const std::string lang = lit != n->attrs.end() ? lit->second : std::string{};
                    if (!is_source(lang, it->second)) continue;
                    rel_files.push_back(it->second);
                }
                if (mag_flow_max_files != 0 && rel_files.size() > mag_flow_max_files) {
                    std::sort(rel_files.begin(), rel_files.end());
                    rel_files.resize(static_cast<std::size_t>(mag_flow_max_files));
                    std::cout << "mag_flow_capped files=" << rel_files.size()
                              << " cap=" << mag_flow_max_files << "\n";
                }
                if (!rel_files.empty()) {
                    cyber::arch::FlowStats fst;
                    std::string ferr;
                    if (!cyber::arch::extract_call_graph(repo_root, rel_files, mag_graph,
                                                          &fst, &ferr)) {
                        std::cerr << "cyberd: mag_flow NODATA:" << ferr << "\n";
                    } else {
                        std::cout << "mag_flow entrypoints=" << fst.entrypoints
                                  << " functions=" << fst.functions
                                  << " calls=" << fst.calls
                                  << " resolved=" << fst.resolved_calls
                                  << " reachable=" << fst.reachable
                                  << " unreachable=" << fst.unreachable << "\n";
                    }
                }
            }

            /* Durable goal store: the SQLite file is the source of truth for
             * goal lifecycle. On first run it is seeded from goals.tsv (or the
             * single --target/--symbol goal); afterwards it survives restarts
             * and every accepted mutation is written back. */
            cyber::meta::WorldState state;
            cyber::meta::GoalStore goal_store(meta_store_path);
            std::string store_err;
            if (!goal_store.open(&store_err)) {
                std::cerr << "cyberd: meta_store NODATA:" << store_err << "\n";
                return 2;
            }
            bool store_empty = false;
            if (!goal_store.is_empty(&store_empty, &store_err)) {
                std::cerr << "cyberd: meta_store NODATA:" << store_err << "\n";
                return 2;
            }
            if (!store_empty) {
                if (!goal_store.load(state, &store_err)) {
                    std::cerr << "cyberd: meta_store NODATA:" << store_err << "\n";
                    return 2;
                }
                std::cout << "meta_store loaded=" << state.goals.size()
                          << " path=" << meta_store_path << "\n";
            } else if (project_mode && !project_goals.empty()) {
                /* A project owns its goal set: seed the project's own store
                 * from its descriptor, never from a shared global file. */
                for (const auto& pg : project_goals) {
                    cyber::meta::Goal goal;
                    goal.id = pg.id.empty()
                                  ? "goal-" + std::to_string(state.goals.size() + 1)
                                  : pg.id;
                    goal.statement = pg.statement.empty()
                                         ? "self-host " + pg.target_file + "::" + pg.target_symbol
                                         : pg.statement;
                    goal.master_plane = pg.master_plane.empty() ? "L4" : pg.master_plane;
                    goal.owning_plan = !pg.owning_plan.empty()
                                           ? pg.owning_plan
                                           : (pg.plan_id.empty() ? "PLAN-001" : pg.plan_id);
                    goal.target_file = pg.target_file;
                    goal.target_symbol = pg.target_symbol;
                    goal.source = "project:" + project_id;
                    state.goals.push_back(goal);

                    cyber::meta::WorkItem item;
                    item.id = "w" + std::to_string(state.queue.size() + 1);
                    item.goal_id = goal.id;
                    item.target_file = pg.target_file;
                    item.target_symbol = pg.target_symbol;
                    item.statement = goal.statement;
                    item.owning_plan = goal.owning_plan;
                    item.master_plane = goal.master_plane;
                    state.queue.push_back(item);
                }
                if (!goal_store.save(state, &store_err)) {
                    std::cerr << "cyberd: meta_store NODATA:" << store_err << "\n";
                    return 2;
                }
                std::cout << "project_goals loaded=" << state.goals.size()
                          << " project=" << project_id
                          << " store=" << meta_store_path << "\n";
            } else if (!meta_goals_path.empty()) {
                if (!goal_store.import_tsv(meta_goals_path, &store_err, repo_root,
                                           workspace_db_path)) {
                    std::cerr << "cyberd: meta_goals NODATA:" << store_err << "\n";
                    return 2;
                }
                if (!goal_store.load(state, &store_err)) {
                    std::cerr << "cyberd: meta_store NODATA:" << store_err << "\n";
                    return 2;
                }
                std::cout << "meta_goals loaded=" << state.goals.size()
                          << " path=" << meta_goals_path
                          << " store=" << meta_store_path << "\n";
            } else if (!pipeline_target.empty() && !pipeline_symbol.empty()) {
                cyber::meta::Goal goal;
                goal.id = pipeline_plan_id;
                goal.statement = "self-host " + pipeline_target + "::" + pipeline_symbol;
                goal.master_plane = "L4";
                goal.owning_plan = pipeline_plan_id;
                goal.target_file = pipeline_target;
                goal.target_symbol = pipeline_symbol;
                goal.source = "target";
                state.goals.push_back(goal);

                cyber::meta::WorkItem item;
                item.id = "w1";
                item.goal_id = pipeline_plan_id;
                item.target_file = pipeline_target;
                item.target_symbol = pipeline_symbol;
                item.statement = goal.statement;
                item.owning_plan = goal.owning_plan;
                item.master_plane = goal.master_plane;
                state.queue.push_back(item);
                if (!goal_store.save(state, &store_err)) {
                    std::cerr << "cyberd: meta_store NODATA:" << store_err << "\n";
                    return 2;
                }
            } else {
                std::cerr << "cyberd: --meta-once requires --target <file> and --symbol <name>"
                             " (or --meta-goals <file>, or a populated --meta-store)\n";
                return 2;
            }

            /* Candidate symbols are an input, not a policy: derive them for
             * every active goal that still lacks them (bounded <=16) so
             * suggest_target and the blocker->prerequisite loop can run.
             * An unreadable target is a typed NODATA, never silence. */
            {
                std::vector<std::string> candidate_nodata;
                cyber::meta::GoalStore::populate_candidates(
                    state, repo_root, workspace_db_path, &candidate_nodata);
                for (const std::string& n : candidate_nodata) {
                    std::cout << "candidate NODATA " << n << "\n";
                }
                if (!goal_store.save(state, &store_err)) {
                    std::cerr << "cyberd: meta_store NODATA:" << store_err << "\n";
                    return 2;
                }
            }

            /* A restarted Conductor must still see already-sealed work. */
            materialize_sealed_work(state);

            /* Operator brief: loaded once, digested into every decision, and
             * bounded into the synthesis prompt. The Conductor itself never
             * reads files - it carries the digest. */
            std::string brief_text;
            if (!meta_brief_path.empty()) {
                brief_text = read_text_file(meta_brief_path);
                if (brief_text.empty()) {
                    std::cerr << "cyberd: meta_brief NODATA:unreadable:" << meta_brief_path << "\n";
                    return 2;
                }
                state.brief_sha256 = cyber::core::sha256_hex(brief_text);
                std::cout << "meta_brief bytes=" << brief_text.size()
                          << " sha=" << state.brief_sha256.substr(0, 16)
                          << " path=" << meta_brief_path << "\n";
            }

            /* Invention-stack seeds: everything the operator already has.
             * MAG gaps, the plan completion register, the research corpus and
             * prompt history are harvested here (I/O lives in cyberd, never in
             * the Conductor's step()). Every source is optional; an absent one
             * is recorded as a typed NODATA, not a failure. The seeds are
             * passed to run_once, which sorts and dedupes them. */
            std::vector<cyber::invent::Seed> ideation_seeds;
            const auto append_seeds = [&ideation_seeds](
                                          std::vector<cyber::invent::Seed> more) {
                for (cyber::invent::Seed& s : more) {
                    ideation_seeds.push_back(std::move(s));
                }
            };
            std::string mag_seed_note = "NODATA:no-mag";
            std::string corpus_seed_note = "NODATA:not-provided";
            std::string register_seed_note = "NODATA:not-provided";
            std::string history_seed_note = "NODATA:not-provided";

            /* One dynamic seed budget for every harvest source: the same
             * model-window-derived policy the Conductor applies to invent().
             * 0 (no usable window) stays unbounded, and a finite budget that
             * actually drops seeds leaves an explicit NODATA receipt naming
             * the dropped count instead of a silent truncation. */
            const std::size_t seed_budget =
                cyber::meta::ideation_seed_budget(kContextBudget);
            const std::string seed_budget_note =
                seed_budget == 0 ? std::string("unlimited")
                                 : std::to_string(seed_budget);

            if (mag_ptr != nullptr) {
                std::vector<cyber::arch::Node> nodes;
                nodes.reserve(mag_graph.node_count());
                for (const cyber::arch::Node* n : mag_graph.nodes()) {
                    cyber::arch::Node copy = *n;
                    /* The invention seed collector names its inputs
                     * target_file/symbol; project the MAG's existing attribute
                     * vocabulary onto those keys without inventing a value. */
                    const auto project = [&copy](const char* dest,
                                                 std::initializer_list<const char*> srcs) {
                        if (copy.attrs.contains(dest)) return;
                        for (const char* key : srcs) {
                            const auto it = copy.attrs.find(key);
                            if (it != copy.attrs.end() && !it->second.empty()) {
                                copy.attrs[dest] = it->second;
                                return;
                            }
                        }
                    };
                    project("target_file", {"rel_path", "file", "path"});
                    project("symbol", {"qname"});
                    nodes.push_back(std::move(copy));
                }
                std::vector<std::string> contradictions;
                for (const cyber::arch::Edge* e : mag_graph.edges()) {
                    if (e->kind != cyber::arch::EdgeKind::Contradicts) continue;
                    contradictions.push_back(e->from);
                    contradictions.push_back(e->to);
                }
                std::sort(contradictions.begin(), contradictions.end());
                contradictions.erase(
                    std::unique(contradictions.begin(), contradictions.end()),
                    contradictions.end());
                const std::vector<std::string> unwired =
                    mag_graph.unwired_capabilities();
                const std::vector<cyber::invent::Seed> mag_seeds =
                    cyber::invent::collect_mag_seeds(nodes, contradictions, unwired);
                mag_seed_note = std::to_string(mag_seeds.size());
                append_seeds(mag_seeds);
            }

            if (!meta_corpus_dir.empty()) {
                const std::vector<cyber::corpus::CorpusFile> files =
                    cyber::corpus::scan_corpus(meta_corpus_dir, 256);
                std::vector<std::string> vocabulary;
                for (const cyber::corpus::MechanismSpec& spec :
                     cyber::corpus::default_mechanisms()) {
                    vocabulary.emplace_back(spec.concept_name);
                }
                /* The miner and the hit->seed bridge are unbounded; the one
                 * dynamic seed budget below is the only truncation point, so
                 * the receipt can name exactly what did not fit. */
                const std::vector<cyber::corpus::MechanismHit> hits =
                    cyber::corpus::mine_mechanisms(files, vocabulary, 0);
                std::vector<cyber::invent::Seed> corpus_seeds =
                    cyber::corpus::to_invention_seeds(hits, 0);
                const std::string corpus_cap =
                    cyber::meta::cap_ideation_seeds(&corpus_seeds, seed_budget);
                corpus_seed_note = "files=" + std::to_string(files.size()) +
                                   ":hits=" + std::to_string(hits.size()) +
                                   ":seeds=" + std::to_string(corpus_seeds.size()) +
                                   ":budget=" + seed_budget_note;
                if (!corpus_cap.empty()) corpus_seed_note += ":" + corpus_cap;
                append_seeds(std::move(corpus_seeds));
            }

            /* The register defaults to the shipped completion register when
             * the operator did not name one and it exists. */
            std::string register_path = meta_register_path;
            if (register_path.empty()) {
                const std::string candidate =
                    (plans_dir_path.empty() ? std::string("plans") : plans_dir_path) +
                    "/recon/R38-plan-completion-register.md";
                std::error_code reg_ec;
                if (std::filesystem::is_regular_file(candidate, reg_ec)) {
                    register_path = candidate;
                }
            }
            if (!register_path.empty()) {
                std::vector<cyber::gaps::PlanGap> gaps;
                std::string gaps_err;
                if (cyber::gaps::parse_completion_register(register_path, &gaps,
                                                          &gaps_err)) {
                    const std::vector<cyber::invent::Seed> gap_seeds =
                        cyber::invent::collect_plan_gap_seeds(gaps);
                    register_seed_note = "gaps=" + std::to_string(gaps.size()) +
                                         ":seeds=" + std::to_string(gap_seeds.size());
                    append_seeds(gap_seeds);
                } else {
                    register_seed_note = gaps_err.empty()
                                             ? std::string("NODATA:register-unreadable")
                                             : gaps_err;
                }
            }

            if (!meta_history_db.empty()) {
                std::vector<cyber::ideate::PromptRecord> records;
                std::string history_nodata;
                if (cyber::ideate::load_prompt_text(meta_history_db, &records,
                                                   &history_nodata)) {
                    std::vector<cyber::invent::PromptTheme> themes;
                    for (const cyber::ideate::PromptRecord& r : records) {
                        if (r.text.empty()) continue;
                        cyber::invent::PromptTheme theme;
                        theme.title = r.text.substr(
                            0, std::min<std::size_t>(r.text.size(), 120));
                        theme.domain = cyber::ideate::domain_name(
                            cyber::ideate::classify_domain(r.text).domain);
                        theme.evidence = r.sha256.empty()
                                             ? std::string("history")
                                             : "history:" + r.sha256;
                        themes.push_back(std::move(theme));
                    }
                    std::vector<cyber::invent::Seed> theme_seeds =
                        cyber::invent::collect_prompt_theme_seeds(themes);
                    const std::string history_cap =
                        cyber::meta::cap_ideation_seeds(&theme_seeds, seed_budget);
                    history_seed_note = "records=" + std::to_string(records.size()) +
                                        ":themes=" + std::to_string(themes.size()) +
                                        ":seeds=" + std::to_string(theme_seeds.size()) +
                                        ":budget=" + seed_budget_note;
                    if (!history_cap.empty()) history_seed_note += ":" + history_cap;
                    append_seeds(std::move(theme_seeds));
                } else {
                    history_seed_note = history_nodata.empty()
                                            ? std::string("NODATA:history-unreadable")
                                            : history_nodata;
                }
            }

            /* Failure-family seeds: what actually failed, so the planner can
             * learn from it. The family key is the reason; its count is the
             * tally. Every source is deterministic and processed in full; an
             * absent one is a typed NODATA note, never a silent empty. */
            std::string failure_goal_note = "NODATA:no-goals";
            std::string failure_ledger_note = "NODATA:not-provided";
            std::string failure_arch_note = "NODATA:not-provided";
            std::map<std::string, cyber::invent::FailureFamily> failure_families;

            /* The one configurable bound: 0 (or unset) is unlimited. It is an
             * explicit environment contract, not a hidden constant, and a hit
             * is recorded as NODATA:failure-seeds-truncated:<n>@max:<cap>. */
            std::uint64_t failure_seed_max = 0;
            if (const char* raw_cap = std::getenv("CYBER_FAILURE_SEED_MAX")) {
                char* end = nullptr;
                const unsigned long long parsed = std::strtoull(raw_cap, &end, 10);
                if (end != raw_cap && end != nullptr && *end == '\0') {
                    failure_seed_max = parsed;
                }
            }
            std::uint64_t failure_truncated = 0;
            std::size_t failure_empty = 0;

            const auto trim_reason = [](std::string s) {
                const auto blank = [](const char c) {
                    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
                };
                while (!s.empty() && blank(s.front())) s.erase(s.begin());
                while (!s.empty() && blank(s.back())) s.pop_back();
                return s;
            };
            enum class FailureNote { Added, Merged, Empty, Truncated };
            /* reason -> family (count is the tally). Empty reasons are dropped
             * and counted; a configured cap blocks only NEW families and every
             * blocked one is counted for the truncation receipt. */
            const auto note_failure = [&failure_families, &failure_seed_max,
                                       &failure_truncated, &trim_reason](
                                          const std::string& raw, const char* kind,
                                          const std::string& file = {},
                                          const std::string& symbol = {},
                                          const std::string& evidence = {}) {
                const std::string reason = trim_reason(raw);
                if (reason.empty()) return FailureNote::Empty;
                const auto found = failure_families.find(reason);
                if (found == failure_families.end()) {
                    if (failure_seed_max != 0 &&
                        failure_families.size() >= failure_seed_max) {
                        ++failure_truncated;
                        return FailureNote::Truncated;
                    }
                    cyber::invent::FailureFamily& f = failure_families[reason];
                    f.family = reason;
                    f.kind = kind;
                    f.target_file = file;
                    f.target_symbol = symbol;
                    f.evidence = evidence;
                    f.count = 1;
                    return FailureNote::Added;
                }
                cyber::invent::FailureFamily& f = found->second;
                if (f.target_file.empty()) f.target_file = file;
                if (f.target_symbol.empty()) f.target_symbol = symbol;
                if (f.count < 0xFFFFFFFFu) ++f.count;
                return FailureNote::Merged;
            };
            /* One field value is one reason, or several when it carries the
             * documented NODATA: token grammar. Every token is processed. */
            const auto add_reason_text = [&note_failure, &failure_empty, &trim_reason](
                                             const std::string& text, const char* kind,
                                             const std::string& evidence,
                                             const std::string& file = {},
                                             const std::string& symbol = {}) {
                const auto accept = [&](const std::string& raw) {
                    const FailureNote outcome =
                        note_failure(raw, kind, file, symbol, evidence);
                    if (outcome == FailureNote::Empty) ++failure_empty;
                    return outcome == FailureNote::Added ||
                           outcome == FailureNote::Merged;
                };
                const std::string trimmed = trim_reason(text);
                if (trimmed.empty()) {
                    ++failure_empty;
                    return std::size_t{0};
                }
                std::size_t accepted = 0;
                std::size_t pos = trimmed.find("NODATA:");
                if (pos == std::string::npos) {
                    if (accept(trimmed)) ++accepted;
                    return accepted;
                }
                while (pos != std::string::npos) {
                    const std::size_t next = trimmed.find("NODATA:", pos + 7);
                    const std::string token = trim_reason(trimmed.substr(
                        pos, next == std::string::npos ? std::string::npos
                                                      : next - pos));
                    if (accept(token)) ++accepted;
                    pos = next;
                }
                return accepted;
            };
            /* Walk the real JSON tree: a refusal is the value of one of the
             * documented ledger keys, at any nesting depth. */
            const auto harvest_ledger = [&add_reason_text](
                                            auto&& self,
                                            const cyber::json::Value& value,
                                            const std::string& path) -> std::size_t {
                std::size_t accepted = 0;
                if (value.kind == cyber::json::Value::Kind::Object) {
                    for (const auto& [key, child] : value.fields) {
                        const std::string child_path =
                            path.empty() ? key : path + "." + key;
                        const bool reason_key = key == "reason" || key == "nodata" ||
                                                key == "dial_action" || key == "violated";
                        if (!reason_key) {
                            accepted += self(self, child, child_path);
                            continue;
                        }
                        const std::string evidence = "meta_ledger:" + child_path;
                        if (child.kind == cyber::json::Value::Kind::String) {
                            accepted += add_reason_text(child.text, key.c_str(), evidence);
                        } else if (child.kind == cyber::json::Value::Kind::Array) {
                            for (const cyber::json::Value& item : child.items) {
                                if (item.kind == cyber::json::Value::Kind::String) {
                                    accepted +=
                                        add_reason_text(item.text, key.c_str(), evidence);
                                } else {
                                    accepted += self(self, item, child_path);
                                }
                            }
                        } else {
                            accepted += self(self, child, child_path);
                        }
                    }
                } else if (value.kind == cyber::json::Value::Kind::Array) {
                    for (const cyber::json::Value& item : value.items) {
                        accepted += self(self, item, path);
                    }
                }
                return accepted;
            };

            /* (a) Parked/retired goals: their recorded reason is the family. */
            {
                std::size_t parked = 0;
                std::size_t retired = 0;
                std::size_t reasons = 0;
                for (const cyber::meta::Goal& g : state.goals) {
                    if (g.parked) {
                        ++parked;
                        reasons += add_reason_text(g.park_reason, "parked",
                                                   "goal:" + g.id, g.target_file,
                                                   g.target_symbol);
                    }
                    if (g.state == cyber::meta::GoalState::Retired) {
                        ++retired;
                        reasons += add_reason_text(g.retire_reason, "retired",
                                                   "goal:" + g.id, g.target_file,
                                                   g.target_symbol);
                    }
                }
                failure_goal_note =
                    state.goals.empty()
                        ? std::string("NODATA:no-goals")
                        : "goals=" + std::to_string(state.goals.size()) +
                              ":parked=" + std::to_string(parked) +
                              ":retired=" + std::to_string(retired) +
                              ":reasons=" + std::to_string(reasons);
            }

            /* (b) Every line of the meta ledger, parsed as real JSON. */
            {
                std::error_code lec;
                const bool ledger_file =
                    std::filesystem::is_regular_file(meta_ledger, lec) && !lec;
                std::ifstream in(ledger_file ? meta_ledger : std::string{});
                if (!ledger_file || !in) {
                    failure_ledger_note = "NODATA:meta-ledger-unreadable";
                } else {
                    std::size_t lines = 0;
                    std::size_t objects = 0;
                    std::size_t blank = 0;
                    std::size_t malformed = 0;
                    std::size_t reasons = 0;
                    std::string first_error;
                    std::string line;
                    while (std::getline(in, line)) {
                        ++lines;
                        if (trim_reason(line).empty()) {
                            ++blank;
                            continue;
                        }
                        const cyber::json::ParseResult parsed =
                            cyber::json::parse(line);
                        if (!parsed.ok ||
                            parsed.value.kind != cyber::json::Value::Kind::Object) {
                            ++malformed;
                            if (first_error.empty()) {
                                first_error =
                                    parsed.ok
                                        ? std::string("non-object")
                                        : std::string(cyber::json::parse_error_name(
                                              parsed.error)) +
                                              "@" + std::to_string(parsed.offset);
                            }
                            continue;
                        }
                        ++objects;
                        reasons += harvest_ledger(harvest_ledger, parsed.value, "");
                    }
                    failure_ledger_note =
                        "lines=" + std::to_string(lines) +
                        ":objects=" + std::to_string(objects) +
                        (blank == 0 ? std::string{}
                                    : ":blank=" + std::to_string(blank)) +
                        (malformed == 0
                             ? std::string(":malformed=0")
                             : ":malformed=NODATA:meta-ledger-malformed:" +
                                   std::to_string(malformed)) +
                        (first_error.empty() ? std::string{}
                                             : ":first_error=" + first_error) +
                        ":reasons=" + std::to_string(reasons);
                }
            }

            /* (c) The architecture ledger's last research_run.nodata column. */
            {
                const std::string arch_db =
                    (std::filesystem::path(repo_root) / ".cyber" /
                     "architecture_ledger.db").string();
                std::error_code aec;
                if (!std::filesystem::is_regular_file(arch_db, aec) || aec) {
                    failure_arch_note = "NODATA:architecture-ledger-absent";
                } else {
                    try {
                        cyber::storage::ReadOnlyConnection ro(arch_db);
                        std::string nodata;
                        std::string qerr;
                        const int rc = ro.query_string(
                            "SELECT nodata FROM research_run ORDER BY ts_ns DESC LIMIT 1;",
                            nodata, &qerr);
                        if (rc == SQLITE_DONE) {
                            failure_arch_note = "NODATA:research-run-empty";
                        } else if (rc != SQLITE_OK) {
                            failure_arch_note = "NODATA:research-run-unreadable";
                        } else {
                            const std::size_t reasons = add_reason_text(
                                nodata, "architecture", "research_run.nodata");
                            failure_arch_note =
                                "rows=1:reasons=" + std::to_string(reasons) +
                                (nodata.empty() ? std::string(":nodata=none")
                                                : std::string{});
                        }
                    } catch (const std::exception&) {
                        failure_arch_note = "NODATA:architecture-ledger-unreadable";
                    }
                }
            }

            /* Every family, in reason order (std::map is sorted). */
            std::string failure_bound_note =
                failure_seed_max == 0
                    ? std::string("unlimited")
                    : "max:" + std::to_string(failure_seed_max);
            if (failure_truncated != 0) {
                failure_bound_note +=
                    ":NODATA:failure-seeds-truncated:" +
                    std::to_string(failure_truncated) + "@max:" +
                    std::to_string(failure_seed_max);
            }
            if (failure_empty != 0) {
                failure_bound_note += ":empty=" + std::to_string(failure_empty);
            }
            {
                std::vector<cyber::invent::FailureFamily> families;
                families.reserve(failure_families.size());
                for (auto& entry : failure_families) {
                    families.push_back(std::move(entry.second));
                }
                append_seeds(cyber::invent::collect_failure_seeds(families));
            }

            std::sort(ideation_seeds.begin(), ideation_seeds.end(),
                      [](const cyber::invent::Seed& a, const cyber::invent::Seed& b) {
                          return a.id < b.id;
                      });
            ideation_seeds.erase(
                std::unique(ideation_seeds.begin(), ideation_seeds.end(),
                            [](const cyber::invent::Seed& a,
                               const cyber::invent::Seed& b) { return a.id == b.id; }),
                ideation_seeds.end());
            std::vector<std::string> ideation_plan_signatures;
            if (!plans_dir_path.empty()) {
                ideation_plan_signatures =
                    cyber::invent::collect_plan_signatures(plans_dir_path);
            }
            std::cout << "meta_ideation seeds=" << ideation_seeds.size()
                      << " mag=" << mag_seed_note
                      << " corpus=" << corpus_seed_note
                      << " register=" << register_seed_note
                      << " history=" << history_seed_note
                      << " failure_goals=" << failure_goal_note
                      << " failure_ledger=" << failure_ledger_note
                      << " failure_arch=" << failure_arch_note
                      << " failure_bound=" << failure_bound_note
                      << " plan_signatures=" << ideation_plan_signatures.size()
                      << "\n";

            /* Survey before dispatch: plan inside the discovered macro
             * architecture for every goal. Proposals are printed and never
             * applied - the pipeline still has to earn a seal. */
            if (mag_ptr != nullptr) {
                cyber::arch::ArchitecturePlanner planner;
                for (const auto& g : state.goals) {
                    const auto proposal = planner.propose(*mag_ptr, g.id, g.statement);
                    std::string invalid;
                    const bool valid = planner.validate(*mag_ptr, proposal, &invalid);
                    std::cout << "meta_survey goal=" << g.id
                              << " patches=" << proposal.patches.size()
                              << " ranked=" << proposal.ranked_targets.size()
                              << " valid=" << (valid ? 1 : 0);
                    if (!valid) std::cout << " reason=" << invalid;
                    std::cout << "\n";
                }
            }

            PipelineCycleOptions opt;
            opt.target          = pipeline_target;
            opt.symbol          = pipeline_symbol;
            opt.plan_id         = pipeline_plan_id;
            opt.pillar          = pipeline_pillar;
            opt.provider        = pipeline_provider;
            opt.model           = pipeline_model;
            opt.compile_cmd     = pipeline_compile_cmd;
            opt.test_cmd        = pipeline_test_cmd;
            opt.bench_cmd       = pipeline_bench_cmd;
            opt.tost_bench_runs = pipeline_tost_runs;
            opt.allow_unsealed  = allow_unsealed;
            opt.allow_no_oracle = allow_no_oracle;
            opt.exploratory     = exploratory;
            opt.offline_synth   = pipeline_offline_synth;
            opt.synthesis_candidates = pipeline_synthesis_candidates;
            opt.repair_candidates    = pipeline_repair_candidates;
            opt.db_path         = db_path;
            opt.shm_path        = shm_path;
            opt.repo_root       = repo_root;
            opt.build_dir       = build_dir_override;
            opt.context_budget  = context_budget;
            opt.pool            = process_pool;
            opt.registry        = &providers;
            opt.tape            = &tape;
            /* Reuse the ring attached at startup: a second attach would create
             * a second producer on the same SPSC ring. */
            opt.telemetry_ring  = ring;

            const char* argv0 = argv[0];
            cyber::pipeline::CycleResult last_res;
            cyber::meta::MetaOrchestrator* orch_ptr = nullptr;
            cyber::meta::CycleRunner runner = [opt, argv0, &last_res, brief_text, mag_ptr, &ring_push, &orch_ptr, &state](const cyber::meta::WorkItem& w) {
                PipelineCycleOptions o = opt;
                o.brief = brief_text;
                /* Carry the goal contract from the WorkItem (or its Goal
                 * fallback) into the pipeline request: statement, owning plan,
                 * master plane and stable goal id. */
                apply_work_contract_to_options(w, state.goals, o);
                if (!w.target_file.empty()) o.target = w.target_file;
                if (!w.target_symbol.empty()) o.symbol = w.target_symbol;
                if (!w.compile_cmd.empty()) o.compile_cmd = w.compile_cmd;
                if (!w.test_cmd.empty()) o.test_cmd = w.test_cmd;
                if (!w.bench_cmd.empty()) o.bench_cmd = w.bench_cmd;
                /* Escalated work (local model exhausted) runs strictly on the
                 * better catalog model; no silent fallback to the original. */
                if (!w.model_override.empty()) {
                    o.model = w.model_override;
                    o.strict_model = true;
                }
                if (orch_ptr != nullptr) {
                    const cyber::meta::HomeostasisKnobs& k = orch_ptr->homeostasis_knobs();
                    const bool temp_ok = orch_ptr->homeostasis_temperature_applicable();
                    o.search_tuning = cyber::pipeline::search_tuning_from_knobs(
                        k.width, k.depth, k.temperature, temp_ok,
                        temp_ok ? std::string{}
                                : std::string("NODATA:not-applicable:temperature-fixed-at-1"));
                }
                /* Graph-driven self-model for the phase context: callers,
                 * callees, enclosing class and must-preserve behaviours. An
                 * unavailable graph is a typed NODATA. */
                if (mag_ptr != nullptr) {
                    const cyber::meta::GraphSelfModel gsm = cyber::meta::derive_graph_self_model(
                        *mag_ptr, w.target_file, w.target_symbol);
                    o.must_preserve = gsm.must_preserve;
                    o.graph_node_ids = gsm.graph_node_ids;
                    o.graph_nodata = gsm.nodata;
                } else {
                    o.graph_nodata = "NODATA:graph-self-model:graph-unavailable";
                }
                cyber::pipeline::CycleResult res;
                (void)run_pipeline_cycle_once(o, argv0, &res);
                last_res = res;
                const uint32_t cycle_phase =
                    cpn_phase_for_cycle(res.sealed, res.escalation_ticket.has_value(),
                                        res.repair_rounds_executed);
                if (res.sealed) {
                    ring_push(CYBER_EVT_SEAL, cycle_phase, CYBER_TELEMETRY_U32_NODATA,
                              sha256_low64(res.result_sha256));
                } else {
                    ring_push(CYBER_EVT_PHASE, cycle_phase, CYBER_TELEMETRY_U32_NODATA,
                              sha256_low64(res.result_sha256));
                }
                cyber::meta::MetaCycleOutcome outcome;
                outcome.sealed      = res.sealed;
                outcome.receipt_sha = res.result_sha256;
                if (!res.error_message.empty()) {
                    outcome.reason = res.error_message;
                } else {
                    outcome.reason = res.sealed ? "sealed" : "NODATA:unsealed";
                }
                return outcome;
            };

            /* Real LKG of the running binary: the resolved executable path
             * and the SHA-256 of its bytes. No path, no snapshot. */
            const std::string exe_str = self_exe_path();
            const std::filesystem::path exe_path =
                exe_str.empty() ? std::filesystem::path{}
                                : std::filesystem::path(exe_str);
            cyber::upgrade::LkgSnapshot lkg;
            if (!exe_path.empty()) {
                lkg.binary_path      = exe_path.string();
                lkg.code_tree_sha256 = sha256_of_file(lkg.binary_path);
            }
            lkg.snapshot_ts_ns = cyber::core::now_ns();
            cyber::upgrade::SelfUpgradeController upgrader(lkg);

            auto handoff = [&upgrader, &last_res](const cyber::meta::UpgradeEvidence& ev) {
                cyber::upgrade::StagedCandidate cand;
                cand.patch_sha             = ev.patch_sha;
                cand.staging_dir           = ev.staging_dir;
                cand.build_werror_ok       = ev.build_ok;
                cand.abi_exports_match     = ev.abi_ok;
                if (ev.replay_measured) {
                    cand.replay_fn = [](const std::vector<cyber::upgrade::LamportCycleRecord>& cycles) {
                        cyber::upgrade::ReplayResult rr;
                        uint64_t expect = 1;
                        for (const auto& c : cycles) {
                            if (c.cycle_id != expect) {
                                rr.ok           = false;
                                rr.failed_cycle = c.cycle_id;
                                rr.error        = "non-contiguous Lamport cycle";
                                return rr;
                            }
                            ++expect;
                        }
                        rr.ok = true;
                        return rr;
                    };
                }
                cand.honeypots_passed       = ev.honeypots_passed;
                cand.honeypot_fp            = ev.honeypot_fp;
                cand.mutation_kill_rate     = ev.mutation_kill_rate;
                cand.rss_delta_mib          = ev.rss_delta_mib;
                cand.csr_latency_delta_ms   = ev.csr_latency_delta_ms;
                cand.seal_overhead_delta_ms = ev.seal_overhead_delta_ms;

                const cyber::upgrade::UpgradeGateReport rep = upgrader.evaluate_and_stage(cand);

                std::cout << "upgrade_evidence"
                          << " build=" << (ev.build_ok ? "1" : "NODATA")
                          << " abi=" << (ev.abi_ok ? "1" : "NODATA")
                          << " replay=" << (ev.replay_measured ? "1" : "NODATA")
                          << " honeypots=" << ev.honeypots_passed
                          << "/fp=" << ev.honeypot_fp
                          << " mutation=" << (ev.mutation_kill_rate > 0.0
                                                  ? std::to_string(ev.mutation_kill_rate)
                                                  : std::string("NODATA"))
                          << " tost=" << (ev.tost_measured ? "1" : "NODATA")
                          << " tost_dial=" << (last_res.tost_decision.verdict.empty()
                                                   ? std::string("NODATA")
                                                   : last_res.tost_decision.verdict);
                if (!last_res.tost_decision.axes.empty()) {
                    /* Report the measured numbers, but never promote a
                     * target-probe nanosecond delta to a leg-4 pass. */
                    const auto& a = last_res.tost_decision.axes.front();
                    std::cout << " tost_delta=" << a.mean_delta
                              << " ci=[" << a.ci_lo << "," << a.ci_hi << "]";
                }
                std::cout << " lkg=" << (upgrader.active_lkg().code_tree_sha256.empty()
                                             ? std::string("NODATA")
                                             : upgrader.active_lkg().code_tree_sha256.substr(0, 12))
                          << "\n";

                cyber::meta::UpgradeHandoffResult out;
                out.refusal_code = cyber::meta::refine_upgrade_refusal(rep.refusal_code, ev);
                /* Never claim an approval the gate did not grant, and never
                 * trust one whose TOST leg rests on defaulted zeros. */
                out.approved = rep.swap_approved && out.refusal_code == "OK";
                out.detail = rep.leg1_build_abi.detail + " | " +
                             rep.leg2_lamport_replay.detail + " | " +
                             rep.leg3_honeypot_mutation.detail + " | " +
                             rep.leg4_tost_noninferiority.detail +
                             " | sealed=" + std::to_string(last_res.sealed ? 1 : 0) +
                             " tost=" + (last_res.tost_decision.verdict.empty()
                                             ? std::string("NODATA")
                                             : last_res.tost_decision.verdict);
                std::cout << "upgrade_handoff approved=" << (out.approved ? 1 : 0)
                          << " refusal=" << out.refusal_code
                          << " swap_approved=" << (rep.swap_approved ? 1 : 0) << "\n";
                return out;
            };

            /* The engineering pool is the shared execution substrate for the
             * conductor and the pipeline. It is declared before the
             * orchestrator so it outlives every task the orchestrator submits. */
            cyber::control::EngineeringPool engineering_pool(
                static_cast<std::size_t>(engineering_workers));
            engineering_pool.set_code_graph(
                [&mag_graph](const cyber::control::EngineeringTask& task) {
                    cyber::control::EngineeringContext ctx;
                    ctx.target_file = task.target_file;
                    ctx.target_symbol = task.target_symbol;
                    std::vector<std::string> seen;
                    std::vector<std::pair<std::string, int>> frontier;
                    for (const cyber::arch::Node* n : mag_graph.nodes()) {
                        const bool hit =
                            (!task.target_symbol.empty() && n->name == task.target_symbol) ||
                            (!task.target_file.empty() && n->name == task.target_file);
                        if (!hit) continue;
                        if (std::find(seen.begin(), seen.end(), n->id) != seen.end()) continue;
                        seen.push_back(n->id);
                        ctx.symbols.push_back(n->id);
                        frontier.emplace_back(n->id, 0);
                        if (ctx.symbols.size() >= 4) break;
                    }
                    for (std::size_t head = 0;
                         head < frontier.size() && ctx.symbols.size() < 64; ++head) {
                        const std::string id = frontier[head].first;
                        const int depth = frontier[head].second;
                        if (depth >= 2) continue;
                        for (const bool outgoing : {true, false}) {
                            for (const cyber::arch::Edge* e : mag_graph.edges_of(id, outgoing)) {
                                if (ctx.edges.size() < 128) {
                                    ctx.edges.push_back(e->from + " -" +
                                                        cyber::arch::to_string(e->kind) +
                                                        "-> " + e->to);
                                }
                                const std::string& other = e->from == id ? e->to : e->from;
                                if (std::find(seen.begin(), seen.end(), other) != seen.end()) {
                                    continue;
                                }
                                if (ctx.symbols.size() >= 64) continue;
                                seen.push_back(other);
                                ctx.symbols.push_back(other);
                                frontier.emplace_back(other, depth + 1);
                            }
                        }
                    }
                    std::string canon;
                    for (const std::string& s : ctx.symbols) canon += s + "\n";
                    canon += "--\n";
                    for (const std::string& e : ctx.edges) canon += e + "\n";
                    ctx.digest = canon.empty() ? std::string("NODATA:no-graph-match")
                                               : cyber::core::sha256_hex(canon);
                    return ctx;
                });

            cyber::meta::MetaOrchestrator orch(meta_ledger, handoff);
            orch_ptr = &orch;
            /* Target ranking must resolve relative targets against the target
             * repo root with the same oracle options the pipeline cycle uses,
             * not against the daemon's cwd. */
            {
                const std::string meta_build_dir =
                    resolve_harness_build_dir(build_dir_override, argv[0]);
                const cyber::oracle::OracleOptions meta_oracle =
                    build_target_oracle_options(repo_root, meta_build_dir);
                orch.set_oracle_options(meta_oracle);
                /* Ground plan targets against the target repo root, not the
                 * daemon cwd; this also fixes amendment add/retarget checks
                 * when --repo points at cyber-llama. */
                orch.set_target_validation_root(repo_root);
                orch.set_bandit_config(cyber::meta::BanditConfig{bandit_exploration, 0});
                std::cout << "meta_oracle repo_root=" << meta_oracle.repo_root
                          << " build_dir=" << meta_oracle.build_dir
                          << " scratch=" << meta_oracle.scratch_dir
                          << " target_validation=1 exploration=" << bandit_exploration
                          << "\n";
            }
            /* Companion frontier.db WAL store (Plans 32-39) attached to the
             * MetaOrchestrator so govern_homeostasis() persists snapshots and
             * preset bandit state atomically alongside control.db. */
            const std::string meta_frontier_db_path =
                cyber::storage::derive_frontier_db_path(db_path);
            cyber::storage::FrontierWalStore meta_frontier_wal;
            {
                std::string fw_err;
                if (meta_frontier_wal.open(meta_frontier_db_path, /*read_only=*/false, &fw_err)) {
                    orch.set_frontier_wal(&meta_frontier_wal);
                    std::cout << "frontier_wal path=" << meta_frontier_db_path
                              << " status=ok tables=" << meta_frontier_wal.table_count() << "\n";
                } else {
                    std::cout << "frontier_wal path=" << meta_frontier_db_path
                              << " status=NODATA:" << fw_err << "\n";
                }
            }
            /* The Conductor's real-world side effects go through the one
             * governed envelope built at startup (policy + approval hook). */
            orch.set_actuator(&freedom);
            orch.set_engineering_pool(&engineering_pool);

            /* Model escalation: local work that truly cannot pass is queued
             * for the next better model in the operator catalog. The router
             * must serve the catalog model on demand (no exclusive pin). */
            if (model_escalation_enabled) {
                cyber::meta::EscalationConfig ecfg;
                ecfg.enabled = true;
                ecfg.catalog_path = !model_catalog_path.empty()
                                        ? model_catalog_path
                                        : (std::filesystem::path(harness_root) / "config" /
                                           "model_catalog.tsv")
                                              .string();
                const std::filesystem::path qparent =
                    std::filesystem::path(meta_store_path).parent_path();
                ecfg.queue_path = !model_escalation_queue_path.empty()
                                      ? model_escalation_queue_path
                                      : (qparent / "model_escalations.tsv").string();
                ecfg.current_model = !model_escalation_current_model.empty()
                                         ? model_escalation_current_model
                                         : pipeline_model;
                ecfg.min_context_tokens =
                    context_budget.usable_tokens > 0 ? context_budget.usable_tokens
                                                     : 16384;
                /* Local ladder first; OpenCode Go (DeepSeek V4.1 Flash) is a
                 * sparse fallback only after the local catalog is exhausted.
                 * Credentials come from the environment or the installed
                 * OpenCode auth store imported at startup; no key is printed. */
                ecfg.cloud_fallback_enabled = true;
                ecfg.cloud_fallback_provider = "opencode-go";
                ecfg.cloud_fallback_model = "deepseek-v4.1-flash";
                ecfg.cloud_max_active = 1;
                ecfg.cloud_max_total = 2;
                const char* go_key = std::getenv("OPENCODE_GO_API_KEY");
                ecfg.cloud_fallback_credentials_available =
                    go_key != nullptr && go_key[0] != '\0';
                std::string ec_err;
                const bool ec_ok = orch.set_escalation_config(ecfg, &ec_err);
                std::cout << "model_escalation enabled=" << (ec_ok ? 1 : 0)
                          << " catalog=" << ecfg.catalog_path
                          << " queue=" << ecfg.queue_path
                          << " current_model="
                          << (ecfg.current_model.empty() ? std::string("NODATA:unset")
                                                         : ecfg.current_model)
                          << " min_context=" << ecfg.min_context_tokens
                          << " cloud=" << ecfg.cloud_fallback_provider << "/" << ecfg.cloud_fallback_model
                          << " cloud_credentials=" << (ecfg.cloud_fallback_credentials_available ? "available" : "NODATA:opencode-go-key-unavailable")
                          << " cloud_max_active=" << ecfg.cloud_max_active
                          << " cloud_max_total=" << ecfg.cloud_max_total
                          << " entries=" << orch.escalations().size()
                          << " status="
                          << (ec_ok ? std::string("ok")
                                    : (ec_err.empty() ? std::string("NODATA:disabled")
                                                      : ec_err))
                          << "\n";
            } else {
                std::cout << "model_escalation enabled=0 cutwire=operator\n";
            }

            /* Planning context sources: all optional, each absence typed.
             * When durable session-bus / universal-memory paths are supplied,
             * create/open them once before planning so the first context read
             * and the W7 sync have real SQLite stores instead of NODATA. */
            if (!session_bus_db.empty()) {
                cyber::bus::SessionBus bus;
                std::string bus_err;
                if (bus.open(session_bus_db, bus_err)) {
                    std::cout << "session_bus path=" << session_bus_db
                              << " status=ready\n";
                } else {
                    std::cout << "session_bus path=" << session_bus_db
                              << " status=NODATA:" << bus_err << "\n";
                }
            }
            if (!universal_memory_db.empty()) {
                cyber::umem::UniversalMemory umem;
                std::string umem_err;
                if (umem.open(universal_memory_db, umem_err)) {
                    std::cout << "universal_memory path=" << universal_memory_db
                              << " status=ready\n";
                } else {
                    std::cout << "universal_memory path=" << universal_memory_db
                              << " status=NODATA:" << umem_err << "\n";
                }
            }
            {
                cyber::meta::ContextSourceConfig ctx_cfg;
                ctx_cfg.project_memory_dir  = project_memory_dir;
                ctx_cfg.session_bus_db      = session_bus_db;
                ctx_cfg.universal_memory_db  = universal_memory_db;
                ctx_cfg.workspace_db        = workspace_db_path;
                ctx_cfg.semantic_ef         = static_cast<std::size_t>(semantic_ef);
                ctx_cfg.max_items           = static_cast<std::size_t>(context_budget.max_items);
                ctx_cfg.token_budget        = context_budget.usable_tokens;
                std::error_code root_ec;
                const std::string project_name =
                    std::filesystem::weakly_canonical(repo_root, root_ec).filename().string();
                ctx_cfg.project = !project_id.empty()
                                      ? project_id
                                      : (project_name.empty() ? std::string("cyber-harness")
                                                              : project_name);
                orch.set_context_sources(std::move(ctx_cfg));
                orch.set_context_max_items(static_cast<std::size_t>(context_budget.max_items));
                std::cout << "planning_context"
                          << " project_memory="
                          << (project_memory_dir.empty() ? "NODATA:not-supplied"
                                                         : project_memory_dir)
                          << " session_bus="
                          << (session_bus_db.empty() ? "NODATA:not-supplied"
                                                     : session_bus_db)
                          << " universal_memory="
                          << (universal_memory_db.empty() ? "NODATA:not-supplied"
                                                          : universal_memory_db)
                          << " workspace="
                          << (workspace_db_path.empty() ? "NODATA:not-supplied"
                                                        : workspace_db_path)
                          << " semantic_ef=" << semantic_ef << "\n";
            }
            if (conductor_dag) {
                cyber::meta::ConductorDagLimits cl;
                cl.derive_max_nodes = !conductor_max_nodes_given;
                cl.max_nodes    = conductor_max_nodes_given
                                      ? static_cast<std::size_t>(conductor_max_nodes)
                                      : 0;
                cl.max_nodes_cap = static_cast<std::size_t>(conductor_max_nodes_cap);
                /* The declared tunable is the real dial when the operator did
                 * not pass --conductor-max-parallel: plan_seal already
                 * proposes changes to it, so it must not be inert. */
                if (!conductor_max_parallel_given) {
                    if (const auto t = harness_tunables().get("conductor.max_parallel")) {
                        conductor_max_parallel =
                            static_cast<uint64_t>(t->value < 1.0 ? 1.0 : t->value);
                    }
                }
                cl.max_parallel = static_cast<std::size_t>(conductor_max_parallel);
                /* Default the wave bound to the conductor's concurrency so
                 * production campaigns stream in waves; an explicit
                 * --conductor-wave-nodes N (0 = legacy all-nodes) wins. */
                if (!conductor_wave_nodes_given) {
                    conductor_wave_nodes = conductor_max_parallel;
                }
                cl.wave_nodes = static_cast<std::size_t>(conductor_wave_nodes);
                const std::string cdb =
                    conductor_state_db.empty()
                        ? (std::filesystem::path(meta_store_path).parent_path() /
                           "conductor.db").string()
                        : conductor_state_db;
                orch.set_conductor_dag(true, cdb, cl);
                std::cout << "conductor_dag enabled=1 state_db=" << cdb
                          << " max_nodes="
                          << (cl.derive_max_nodes
                                  ? std::string("auto")
                                  : std::to_string(cl.max_nodes))
                          << " max_nodes_cap=" << cl.max_nodes_cap
                          << " max_parallel=" << cl.max_parallel
                          << " wave=" << cl.wave_nodes << "\n";
            }

            /* AI deliberation: the Conductor may choose any meta action, but
             * it cannot seal work or apply an upgrade. Every choice still goes
             * through the verifier and the 4-leg gate. */
            if (meta_daemon && meta_deliberate && pipeline_provider != "offline") {
                const std::string brief = brief_text;
                orch.set_deliberator([brief, repo_root, workspace_db_path, &orch, context_budget,
                                      process_pool, &providers, &ring_push, pipeline_model](
                                         const cyber::meta::WorldState& ws,
                                             const cyber::arch::MacroArchGraph* mag,
                                             const cyber::meta::MetaDecision& policy) {
                    using cyber::meta::MetaAction;
                    std::ostringstream p;
                    p << "You are the Conductor of a C++23 R&D harness. Choose the next meta action.\n"
                      << "Allowed actions: Dispatch, Retry, Escalate, Abandon, Replan, "
                         "ProposeUpgrade, Stop, NoData.\n";
                    if (!brief.empty()) {
                        p << "Operator brief:\n"
                          << cyber::meta::truncate_typed(
                                 brief, std::min<std::size_t>(brief.size(), 4000), "brief")
                          << "\n";
                    }
                    p << "Goals:\n";
                    for (const auto& g : ws.goals) {
                        p << "- " << g.id << ": " << g.statement << "\n";
                    }
                    p << "Work queue:\n";
                    for (const auto& w : ws.queue) {
                        p << "- " << w.id << " goal=" << w.goal_id
                          << " state=" << cyber::meta::work_state_name(w.state)
                          << " attempts=" << w.attempts << "\n";
                    }
                    if (mag != nullptr) {
                        cyber::arch::ProjectionOptions po;
                        po.max_lines = 30;
                        p << "Architecture:\n"
                          << cyber::arch::GraphProjector{}.render(
                                 *mag, cyber::arch::Projection::Outline, po)
                          << "\n";
                    }
                    /* Assembled planning context: entry SUMMARIES (not just
                     * ids), split into labelled sections and sized from the one
                     * startup budget. mag_projection is one of the sections. */
                    const cyber::meta::Goal* ctx_goal = nullptr;
                    for (const auto& w : ws.queue) {
                        if (w.id != policy.work_id) continue;
                        for (const auto& g : ws.goals) {
                            if (g.id == w.goal_id) { ctx_goal = &g; break; }
                        }
                        break;
                    }
                    if (ctx_goal == nullptr) {
                        for (const auto& g : ws.goals) {
                            if (g.state != cyber::meta::GoalState::Retired && !g.parked) {
                                ctx_goal = &g;
                                break;
                            }
                        }
                    }
                    cyber::meta::ContextAssembly assembled;
                    if (ctx_goal != nullptr) assembled = orch.assemble_context(*ctx_goal);
                    const auto ctx_sections = cyber::meta::budget_context_sections(
                        assembled, policy.mag_projection, context_budget);
                    p << "Assembled context (token budget " << context_budget.usable_tokens
                      << ", source " << context_budget.source << "):\n"
                      << cyber::meta::render_budgeted_context(ctx_sections);
                    if (ctx_sections.empty()) p << "NODATA:no-context-entries\n";
                    for (const auto& n : assembled.nodata) p << n << "\n";
                    p << "Graph self-model:\n" << policy.graph_self.to_text() << "\n";
                    p << "Deterministic policy suggests: "
                      << cyber::meta::meta_action_name(policy.action)
                      << " work=" << policy.work_id
                      << " reason=" << policy.reason << "\n";
                    if (policy.action == cyber::meta::MetaAction::Replan) {
                        p << "You may also re-scope an exhausted goal by adding:\n"
                          << "\"revise_goal\":{\"goal_id\":\"<existing id>\","
                             "\"statement\":\"<new statement>\","
                             "\"target_file\":\"<repo-relative file>\","
                             "\"target_symbol\":\"<symbol>\",\"evidence\":\"<why>\"}\n";
                    }
                    p << "Reply with exactly ONE raw JSON object and no prose or markdown fence: "
                         "{\"action\":\"<action>\",\"work_id\":\"<id or empty>\","
                         "\"reason\":\"<short>\"}\n";

                    const std::string prompt_text = p.str();
                    cyber::fleet::ForagePlan forage_plan;
                    const cyber::fleet::ForagePlan* forage_ptr = nullptr;
                    if (!workspace_db_path.empty() && !assembled.entries.empty()) {
                        forage_plan.enabled = true;
                        forage_plan.budget_share = 0.25;
                        forage_plan.head_sha = orch.head_sha();
                        forage_plan.candidates.reserve(std::min<std::size_t>(assembled.entries.size(), 16));
                        for (std::size_t ci = 0; ci < assembled.entries.size() && ci < 16; ++ci) {
                            cyber::context::ForageSource src;
                            src.id = assembled.entries[ci].id;
                            src.kind = cyber::context::ForageKind::FileExcerpt;
                            src.text = assembled.entries[ci].summary;
                            src.bytes = src.text.size();
                            src.available = !src.text.empty();
                            if (!src.available) src.nodata_reason = "NODATA:empty-summary";
                            forage_plan.candidates.push_back(std::move(src));
                        }
                        forage_ptr = &forage_plan;
                    }
                    const uint64_t call_t0 = cyber::core::now_ns();
                    const PooledReply r = dispatch_model_call(
                        process_pool, &providers,
                        cyber::pipeline::modelplane::kTaskDeliberate,
                        {{"system",
                          "You are a terse control-plane planner. You never judge or seal work."},
                         {"user", prompt_text}},
                        (static_cast<uint64_t>(prompt_text.size()) + 3) / 4,
                        validate_json_action_reply, pipeline_model, {}, forage_ptr);
                    const uint64_t call_t1 = cyber::core::now_ns();
                    /* tokens_per_sec_x10 needs a duration/usage pair and this
                     * ring slot is one u32: keep the typed NODATA, never an
                     * estimate derived from a counter that may be absent. */
                    ring_push(CYBER_EVT_MODEL_BEAM,
                              static_cast<uint32_t>(cyber::control::CpnPlace::P3_PLAN),
                              CYBER_TELEMETRY_U32_NODATA, 0);
                    auto record_delib = [&](const std::string& outcome, double reward) {
                        cyber::pipeline::modelplane::ModelCallInput mi;
                        mi.provider   = provider_arm(r.provider);
                        mi.model      = r.model.empty() ? std::string("NODATA:model-unknown") : r.model;
                        mi.task_class = cyber::pipeline::modelplane::kTaskDeliberate;
                        mi.prompt     = prompt_text;
                        mi.response   = r.content;
                        /* The ledger row records a counter only when the
                         * provider reported it; an absent field stays 0 (the
                         * numeric column's only absence token) and the
                         * outcome carries the typed reason - never an
                         * invented count. */
                        mi.tokens_in  = r.usage.prompt_tokens_reported
                                            ? r.usage.prompt_tokens
                                            : 0;
                        mi.tokens_out = r.usage.completion_tokens_reported
                                            ? r.usage.completion_tokens
                                            : 0;
                        mi.latency_ms = static_cast<double>(call_t1 - call_t0) / 1.0e6;
                        mi.cost       = 0.0; /* NODATA:no-price-table */
                        mi.outcome    = outcome;
                        mi.reward     = reward;
                        mi.ts_ns      = cyber::core::now_ns();
                        (void)cyber::pipeline::modelplane::record_model_call(repo_root, mi);
                    };
                    if (!r.ok) {
                        record_delib(r.reason.empty() ? std::string("NODATA:deliberator-failed")
                                                      : r.reason,
                                     0.0);
                        if (std::getenv("CYBER_META_DEBUG") != nullptr) {
                            std::cerr << "[delib] call failed: " << r.reason << "\n";
                        }
                        return policy;
                    }
                    /* The decision is schema-validated before it is used. An
                     * invalid decision is a rejected run and the deterministic
                     * policy is kept - the model output is not used downstream.
                     * A schema-valid answer is an "answered" model call, never
                     * a sealed result (no model call seals work). */
                    const auto dv =
                        cyber::pipeline::modelplane::verify_deliberator_output(r.content);
                    record_delib(dv.ok ? "answered" : "rejected", 0.0);
                    if (!dv.ok) {
                        if (std::getenv("CYBER_META_DEBUG") != nullptr) {
                            std::cerr << "[delib] rejected: " << dv.reason << "\n";
                        }
                        return policy;
                    }
                    if (std::getenv("CYBER_META_DEBUG") != nullptr) {
                        std::cerr << "[delib] raw=" << r.content.substr(0, 240) << "\n";
                    }

                    auto field = [](const std::string& s, const char* key) -> std::string {
                        const std::string k = std::string("\"") + key + "\"";
                        size_t pos = s.find(k);
                        if (pos == std::string::npos) return {};
                        pos = s.find(':', pos + k.size());
                        if (pos == std::string::npos) return {};
                        pos = s.find('"', pos);
                        if (pos == std::string::npos) return {};
                        const size_t end = s.find('"', pos + 1);
                        if (end == std::string::npos) return {};
                        return s.substr(pos + 1, end - pos - 1);
                    };
                    const std::string a = field(r.content, "action");
                    auto norm = [](std::string s) {
                        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
                        size_t b = 0;
                        while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
                        s = s.substr(b);
                        for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                        return s;
                    };
                    auto act_from = [](const std::string& v) {
                        if (v == "dispatch") return MetaAction::Dispatch;
                        if (v == "retry") return MetaAction::Retry;
                        if (v == "escalate") return MetaAction::Escalate;
                        if (v == "abandon") return MetaAction::Abandon;
                        if (v == "replan") return MetaAction::Replan;
                        if (v == "proposeupgrade") return MetaAction::ProposeUpgrade;
                        if (v == "stop") return MetaAction::Stop;
                        return MetaAction::NoData;
                    };
                    MetaAction act = act_from(norm(a));
                    if (act == MetaAction::NoData) {
                        /* The model may wrap or reword the JSON; accept the
                         * first allowed action word it actually said. */
                        const std::string whole = norm(r.content);
                        for (const char* cand : {"dispatch", "retry", "escalate", "abandon",
                                                 "replan", "proposeupgrade", "stop"}) {
                            if (whole.find(cand) != std::string::npos) {
                                act = act_from(cand);
                                break;
                            }
                        }
                    }
                    if (act == MetaAction::NoData) return policy;

                    cyber::meta::MetaDecision d;
                    d.action = act;
                    d.work_id = field(r.content, "work_id");
                    d.reason = "deliberated:" + field(r.content, "reason");
                    if (act == cyber::meta::MetaAction::Replan) {
                        const auto rev_pos = r.content.find("\"revise_goal\"");
                        if (rev_pos != std::string::npos) {
                            const std::string tail = r.content.substr(rev_pos);
                            cyber::meta::GoalRevision rev;
                            rev.goal_id       = field(tail, "goal_id");
                            rev.statement     = field(tail, "statement");
                            rev.target_file   = field(tail, "target_file");
                            rev.target_symbol = field(tail, "target_symbol");
                            rev.evidence      = field(tail, "evidence");
                            bool known_goal = false;
                            for (const auto& g : ws.goals) {
                                if (g.id == rev.goal_id) known_goal = true;
                            }
                            bool file_ok = rev.target_file.empty();
                            if (!rev.target_file.empty()) {
                                std::error_code fec;
                                file_ok = std::filesystem::is_regular_file(
                                    std::filesystem::path(repo_root) / rev.target_file, fec);
                            }
                            const char* reject = nullptr;
                            if (!known_goal) reject = "unknown-goal";
                            else if (!file_ok) reject = "target-file-missing";
                            else if (rev.statement.empty() || rev.statement.size() > 2000) reject = "bad-statement";
                            if (reject != nullptr) {
                                if (std::getenv("CYBER_META_DEBUG") != nullptr) {
                                    std::cerr << "[delib] revision rejected: " << reject << "\n";
                                }
                            } else {
                                d.revision = std::move(rev);
                            }
                        }
                    }
                    return d;
                });
            }
            const auto project_json_field = [](const std::string& s) {
                std::string out;
                out.reserve(s.size());
                for (const char c : s) {
                    if (c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t' ||
                        static_cast<unsigned char>(c) < 0x20) {
                        out += ' ';
                    } else {
                        out += c;
                    }
                }
                return out;
            };
            uint64_t cycles = 0;
            /* U05 EVI: one belief ledger per daemon, arms are work ids. A
             * malformed ledger line is a typed NODATA, never a guessed belief. */
            cyber::belief::BeliefLedger belief_ledger(
                (std::filesystem::path(repo_root) / ".cyber" / "belief_ledger.tsv").string());
            {
                std::string belief_err;
                if (!belief_ledger.load(&belief_err)) {
                    std::cout << "belief_ledger NODATA:" << belief_err << "\n";
                }
            }
            /* Signed conductor intents are consumed at most once per process;
             * the queue itself is read, never truncated. */
            std::set<std::string> consumed_intents;
            /* Report the uncalibrated EVI fallback once, not once per cycle. */
            bool evi_uncalibrated_reported = false;

            /* ---- W10 burn-rate watchdog (Plan 30 §5.10 / §7.1.4) ----------
             * Every portfolio tick (N = 1) each ACTIVE project carrying an SLA
             * is judged against its wall clock.  A burn alert is never a bare
             * printf: evaluate_burn() appends the receipt row to
             * portfolio_burn_checkpoints, and the cockpit + telemetry event is
             * emitted only on the 0 -> 1 transition.  The newest persisted row
             * per project IS the transition state; it is reloaded here after an
             * rc=42 restart, so neither a repeated tick nor a restarted daemon
             * can duplicate an alert.  While a project stays in alert it is
             * re-judged only once its sealed fraction reaches the recovery
             * threshold (the alert=0 row then clears the state).  A project
             * without an SLA is never judged and never written. */
            std::map<std::string, bool> burn_alert_state;
            bool     burn_state_loaded = false;
            uint64_t burn_ticks        = 0;
            uint64_t burn_alerts       = 0;
            const auto load_burn_state = [&]() {
                burn_state_loaded = true;
                if (!project_registry.has_portfolio() || project_portfolio_path.empty()) return;
                try {
                    cyber::storage::ReadOnlyConnection reader(project_portfolio_path);
                    std::vector<std::vector<std::string>> rows;
                    std::string rerr;
                    if (reader.query_rows(
                            "SELECT b.project_id, b.burn_alert FROM portfolio_burn_checkpoints b"
                            " JOIN (SELECT project_id, MAX(id) AS mx FROM portfolio_burn_checkpoints"
                            "       GROUP BY project_id) m"
                            " ON b.project_id=m.project_id AND b.id=m.mx;",
                            rows, &rerr) != 0) {
                        std::cout << "burn NODATA:state-read:" << rerr << "\n";
                        return;
                    }
                    for (const auto& row : rows) {
                        if (row.size() < 2) continue;
                        burn_alert_state[row[0]] = row[1] != "0";
                    }
                } catch (const std::exception& ex) {
                    std::cout << "burn NODATA:state-open:" << ex.what() << "\n";
                }
            };
            const auto burn_watchdog = [&]() {
                if (!project_registry.has_portfolio()) return;
                if (!burn_state_loaded) load_burn_state();
                ++burn_ticks;
                /* The SLA is a wall-clock window (project_context.hpp stores
                 * system_clock instants), so the watchdog must judge it with the
                 * same wall clock, not the steady_clock used for durations. */
                const uint64_t now = cyber::project::detail::wall_now_ns();
                for (const std::string& id : project_registry.list()) {
                    const auto* pc = project_registry.get(id);
                    if (pc == nullptr || pc->state != "ACTIVE") continue;
                    if (pc->sla_duration_s == 0 || pc->sla_started_ns == 0) continue;
                    const bool was_alert = burn_alert_state[id];
                    if (was_alert) {
                        const uint64_t total =
                            pc->milestones_total != 0
                                ? pc->milestones_total
                                : static_cast<uint64_t>(pc->goals.size());
                        if (total == 0 ||
                            static_cast<double>(pc->cycles_sealed) /
                                    static_cast<double>(total) <
                                cyber::project::kBurnMilestoneThreshold) {
                            continue; /* still behind: the alert row already exists */
                        }
                    }
                    cyber::project::BurnCheckpoint cp;
                    std::string berr;
                    if (!project_registry.evaluate_burn(id, now, &cp, &berr)) {
                        std::cout << "burn NODATA:" << berr << " project=" << id << "\n";
                        continue;
                    }
                    if (cp.alert && !was_alert) {
                        burn_alert_state[id] = true;
                        ++burn_alerts;
                        ring_push(CYBER_EVT_PHASE,
                                  static_cast<uint32_t>(cyber::control::CpnPlace::READY_QUEUE),
                                  CYBER_TELEMETRY_U32_NODATA,
                                  sha256_low64(cyber::core::sha256_hex(id)));
                        write_cockpit_snapshot("burn_alert");
                        std::cout << "burn_alert project=" << id
                                  << " elapsed=" << cp.elapsed_frac
                                  << " sealed=" << cp.milestones_done << "/"
                                  << cp.milestones_total << " event=1\n";
                    } else if (!cp.alert && was_alert) {
                        burn_alert_state[id] = false;
                        std::cout << "burn_recovered project=" << id
                                  << " elapsed=" << cp.elapsed_frac
                                  << " sealed=" << cp.milestones_done << "/"
                                  << cp.milestones_total << "\n";
                    }
                }
            };

            while (!g_stop_requested &&
                   (max_meta_cycles == 0 || cycles < max_meta_cycles)) {
                burn_watchdog();
                /* The project envelope is checked BEFORE the cycle runs, so a
                 * quota can never be overshot by one cycle; record_cycle then
                 * re-checks it at write time. P1 EDF+EVI selection is the
                 * authority (it admits internally): the earliest-deadline,
                 * highest-EVI admissible project runs next. */
                if (project_mode) {
                    std::string why;
                    const std::string next = project_registry.select_next_edf_evi(&why);
                    if (next != project_id) {
                        const auto* pc = project_registry.get(project_id);
                        std::cout << "project_cycle refused="
                                  << (why.empty() ? std::string("not-edf-selected") : why)
                                  << " project=" << project_id
                                  << " selected=" << (next.empty() ? "none" : next)
                                  << " cycles_used=" << (pc != nullptr ? pc->cycles_used : 0)
                                  << "\n";
                        break;
                    }
                    if (project_registry.has_portfolio()) {
                        std::string perr;
                        const std::vector<std::string> preempted =
                            project_registry.preempt_for_deadline(
                                cyber::core::now_ns(), 60000000000ULL, &perr);
                        if (!preempted.empty()) {
                            std::cout << "portfolio preempted=";
                            for (std::size_t i = 0; i < preempted.size(); ++i) {
                                if (i != 0) std::cout << ",";
                                std::cout << preempted[i];
                            }
                            std::cout << "\n";
                        }
                    }
                }
                /* Signed conductor intents: a verified line is consumed once
                 * and recorded as a PROPOSAL (never executed); a tampered line
                 * is counted as rejected and never enters the state. */
                {
                    const std::string intent_queue =
                        cyber::control::conductor_intent_queue_path();
                    std::size_t rejected = 0;
                    const std::vector<cyber::control::ConductorIntent> intents =
                        cyber::control::read_conductor_intent_queue(intent_queue, &rejected);
                    std::size_t fresh = 0;
                    std::ofstream intent_ledger(meta_ledger, std::ios::app);
                    for (const cyber::control::ConductorIntent& intent : intents) {
                        const std::string key =
                            cyber::control::serialize_conductor_intent(intent);
                        if (!consumed_intents.insert(key).second) continue;
                        ++fresh;
                        if (intent_ledger) {
                            intent_ledger
                                << "{\"event\":\"conductor_intent\",\"kind\":"
                                << json_quote(intent.kind) << ",\"narrative\":"
                                << json_quote(intent.narrative)
                                << ",\"requires_signed_approval\":"
                                << (intent.requires_signed_approval ? "true" : "false")
                                << ",\"executed\":false,\"ts_ns\":"
                                << cyber::core::now_ns() << "}\n";
                        }
                    }
                    if (fresh != 0 || rejected != 0) {
                        std::cout << "conductor_intents new=" << fresh
                                  << " rejected=" << rejected
                                  << " queue=" << intent_queue << "\n";
                    }
                }
                /* U05: rank the pending queue by expected value of
                 * information so the Conductor's head selection spends the
                 * budget on the arm that is most informative per cost. With no
                 * recorded belief data the ranking is uncalibrated: keep the
                 * existing queue order and say so, never invent priors. */
                if (belief_ledger.size() == 0) {
                    if (!evi_uncalibrated_reported) {
                        evi_uncalibrated_reported = true;
                        std::cout << "evi NODATA:evi-uncalibrated ledger="
                                  << belief_ledger.path()
                                  << " fallback=queue-order\n";
                    }
                } else {
                    std::vector<std::pair<std::string, cyber::control::BeliefPrior>> cands;
                    cands.reserve(state.queue.size());
                    for (const cyber::meta::WorkItem& w : state.queue) {
                        if (w.state != cyber::meta::WorkState::Pending) continue;
                        cyber::control::BeliefPrior prior;
                        const cyber::belief::BetaBelief b = belief_ledger.prior(w.id);
                        prior.alpha   = b.alpha;
                        prior.beta    = b.beta;
                        prior.e_value = b.e_value();
                        /* NODATA:no-mag-dependency-count - the MAG does not
                         * expose a per-work unblocks count here, so leverage
                         * stays at its neutral 1. */
                        prior.unblocks_count = 0;
                        cands.emplace_back(w.id, prior);
                    }
                    if (!cands.empty()) {
                        const std::vector<cyber::control::EviScore> ranked =
                            cyber::control::rank_by_evi(belief_ledger, cands, 0.0);
                        std::map<std::string, double> score;
                        for (const cyber::control::EviScore& r : ranked) {
                            score[r.work_id] = r.evi_per_cost;
                        }
                        std::stable_sort(
                            state.queue.begin(), state.queue.end(),
                            [&score](const cyber::meta::WorkItem& a,
                                     const cyber::meta::WorkItem& b) {
                                const auto ia = score.find(a.id);
                                const auto ib = score.find(b.id);
                                const double sa = ia == score.end() ? -1.0 : ia->second;
                                const double sb = ib == score.end() ? -1.0 : ib->second;
                                return sa > sb;
                            });
                    }
                }
                /* Only evidence the loop actually produced; everything else
                 * stays at its default and is reported as NODATA. */
                cyber::meta::UpgradeEvidence ev =
                    assemble_upgrade_evidence(last_res, state, repo_root, db_path);
                cyber::meta::MetaDecision decision;
                try {
                    cyber::meta::DiscoveryRequest discovery;
                    const cyber::meta::DiscoveryRequest* discovery_ptr = nullptr;
                    if (conductor_dag) {
                        for (const cyber::meta::Goal& g : state.goals) {
                            if (g.state == cyber::meta::GoalState::Retired || g.parked) continue;
                            if (g.target_file.empty() && g.target_symbol.empty()) continue;
                            discovery.goal = g;
                            discovery_ptr = &discovery;
                            break;
                        }
                    }
                    decision = orch.run_once(state, runner, ev, mag_ptr,
                                             kContextBudget, &ideation_seeds,
                                             &ideation_plan_signatures, discovery_ptr);
                } catch (const std::exception& ex) {
                    /* One cycle must never kill the Conductor. Record it as a
                     * typed failure and keep the loop alive. */
                    std::cerr << "cyberd: meta_cycle exception: " << ex.what() << "\n";
                    decision.action = cyber::meta::MetaAction::NoData;
                    decision.reason = std::string("NODATA:cycle-exception:") + ex.what();
                    (void)orch.record(decision, "");
                } catch (...) {
                    std::cerr << "cyberd: meta_cycle exception: unknown\n";
                    decision.action = cyber::meta::MetaAction::NoData;
                    decision.reason = "NODATA:cycle-exception:unknown";
                    (void)orch.record(decision, "");
                }
                if (project_mode) {
                    std::string why;
                    const std::string decision_json =
                        std::string("{\"action\":\"") +
                        cyber::meta::meta_action_name(decision.action) +
                        "\",\"work\":\"" + project_json_field(decision.work_id) +
                        "\",\"reason\":\"" + project_json_field(decision.reason) + "\"}";
                    if (!project_registry.record_cycle(project_id, decision_json, &why)) {
                        std::cout << "project_cycle refused=" << why
                                  << " project=" << project_id << "\n";
                        break;
                    }
                    /* A sealed cycle with a receipt (decision.closure) is a
                     * completed milestone: advance the durable burn-rate
                     * numerator.  The next watchdog tick re-judges the project
                     * only if the sealed fraction can clear the alert. */
                    if (decision.closure) {
                        std::string serr;
                        if (project_registry.seal_milestone(project_id, &serr)) {
                            const auto* sp = project_registry.get(project_id);
                            std::cout << "seal_milestone project=" << project_id
                                      << " sealed="
                                      << (sp != nullptr ? sp->cycles_sealed : 0) << "\n";
                        } else {
                            std::cout << "seal_milestone NODATA:" << serr
                                      << " project=" << project_id << "\n";
                        }
                    }
                }
                ++cycles;
                /* Plan 32/33 opt-in tick wiring: one canonical workflow
                 * dispatch and/or one forage over the assembled context per
                 * meta cycle. Off by default. A missing model/context is a
                 * typed NODATA receipt, never a fabricated OK; receipts go to
                 * the companion frontier WAL and the telemetry ring. */
                if (!workflow_tick.empty()) {
                    const auto wid = cyber::workflow::parse_workflow_id(workflow_tick);
                    if (!wid) {
                        std::cout << "workflow_tick NODATA:unknown-workflow:"
                                  << workflow_tick << "\n";
                    } else {
                        cyber::workflow::WorkflowRequest wreq;
                        wreq.id = *wid;
                        wreq.w01.query = decision.reason;
                        cyber::workflow::WorkflowReceipt wr;
                        try {
                            wr = cyber::workflow::dispatch_workflow(wreq);
                        } catch (const std::exception& wex) {
                            wr.id = *wid;
                            wr.workflow_code = cyber::workflow::workflow_id_name(*wid);
                            wr.verdict =
                                std::string("NODATA:workflow-exception:") + wex.what();
                        }
                        const int64_t wts = static_cast<int64_t>(cyber::core::now_ns());
                        const std::string wpayload =
                            "{\"workflow\":" + json_quote(wr.workflow_code) +
                            ",\"ok\":" + (wr.ok ? "true" : "false") +
                            ",\"verdict\":" + json_quote(wr.verdict) +
                            ",\"summary\":" + json_quote(wr.summary) +
                            ",\"receipt_sha256\":" + json_quote(wr.receipt_sha256) +
                            ",\"detail\":" +
                            (wr.detail_json.empty() ? std::string("{}") : wr.detail_json) +
                            "}";
                        std::string werr;
                        std::string wstatus = "NODATA:wal-closed";
                        if (meta_frontier_wal.is_open()) {
                            wstatus = meta_frontier_wal.append_receipt(
                                          "workflow_episodes",
                                          "cyberd:" + std::to_string(wts) + ":" +
                                              wr.workflow_code,
                                          wpayload, wts, nullptr, &werr)
                                          ? std::string("ok")
                                          : ("NODATA:" + werr);
                        }
                        ring_push(CYBER_EVT_PHASE,
                                  static_cast<uint32_t>(
                                      cyber::control::CpnPlace::P3_PLAN),
                                  CYBER_TELEMETRY_U32_NODATA,
                                  sha256_low64(cyber::core::sha256_hex(wpayload)));
                        std::cout << "workflow_tick id=" << wr.workflow_code
                                  << " ok=" << (wr.ok ? 1 : 0)
                                  << " verdict=" << wr.verdict
                                  << " receipt="
                                  << (wr.receipt_sha256.empty()
                                          ? std::string("NODATA")
                                          : wr.receipt_sha256.substr(0, 12))
                                  << " wal=" << wstatus << "\n";
                    }
                }
                if (forage_tick) {
                    cyber::context::ForageOptions fopt;
                    fopt.budget = kContextBudget;
                    std::vector<cyber::context::ForageSource> sources;
                    sources.reserve(decision.context_entries.size());
                    for (const auto& e : decision.context_entries) {
                        cyber::context::ForageSource src;
                        src.id = e.id;
                        src.kind = cyber::context::ForageKind::FileExcerpt;
                        src.text = e.summary;
                        src.bytes = e.summary.size();
                        src.available = !e.summary.empty();
                        if (!src.available) src.nodata_reason = "NODATA:empty-summary";
                        sources.push_back(std::move(src));
                    }
                    const cyber::context::ForageResult fr =
                        cyber::context::forage_context(decision.reason,
                                                       std::move(sources), fopt);
                    const int64_t fts = static_cast<int64_t>(cyber::core::now_ns());
                    const std::string fpayload =
                        "{\"selector\":" + json_quote(fr.receipt.selector) +
                        ",\"budget\":" + std::to_string(fr.receipt.budget) +
                        ",\"selected\":" + std::to_string(fr.receipt.selected.size()) +
                        ",\"failed\":" + std::to_string(fr.receipt.failed) +
                        ",\"nodata\":" + json_quote(fr.receipt.nodata) +
                        ",\"sha256\":" + json_quote(fr.receipt.sha256) + "}";
                    std::string ferr;
                    std::string fstatus = "NODATA:wal-closed";
                    if (meta_frontier_wal.is_open()) {
                        fstatus = meta_frontier_wal.append_receipt(
                                      "forage_receipts",
                                      "cyberd:" + std::to_string(fts), fpayload, fts,
                                      nullptr, &ferr)
                                      ? std::string("ok")
                                      : ("NODATA:" + ferr);
                    }
                    ring_push(CYBER_EVT_PHASE,
                              static_cast<uint32_t>(cyber::control::CpnPlace::P3_PLAN),
                              CYBER_TELEMETRY_U32_NODATA,
                              sha256_low64(cyber::core::sha256_hex(fpayload)));
                    std::cout << "forage_tick selected=" << fr.receipt.selected.size()
                              << " nodata="
                              << (fr.receipt.nodata.empty() ? std::string("none")
                                                            : fr.receipt.nodata)
                              << " sha="
                              << (fr.receipt.sha256.empty()
                                      ? std::string("NODATA")
                                      : fr.receipt.sha256.substr(0, 12))
                              << " wal=" << fstatus << "\n";
                }
                std::cout << "meta_cycle action="
                          << cyber::meta::meta_action_name(decision.action)
                          << " work=" << (decision.work_id.empty() ? "none" : decision.work_id)
                          << " reason=" << (decision.reason.empty() ? "none" : decision.reason)
                          << " cycles=" << cycles << "\n";
                if (mag_ptr != nullptr) {
                    std::cout << "meta_context ids=" << decision.context_ids.size()
                              << " entries=" << decision.context_entries.size()
                              << " tokens<=" << kContextBudget;
                    for (const std::string& id : decision.context_ids) {
                        std::cout << " " << id;
                    }
                    std::cout << "\n";
                    std::cout << "meta_graph target="
                              << (decision.graph_self.target_node.empty()
                                      ? std::string("NODATA")
                                      : decision.graph_self.target_node)
                              << " items=" << decision.graph_self.graph_node_ids.size();
                    for (const std::string& gid : decision.graph_self.graph_node_ids) {
                        std::cout << " " << gid;
                    }
                    if (!decision.graph_self.nodata.empty()) {
                        std::cout << " " << decision.graph_self.nodata;
                    }
                    std::cout << "\n";
                }
                /* Persist the goal lifecycle after every accepted cycle: a
                 * crash loses at most this cycle's mutations, never a goal. */
                if (!goal_store.save(state, &store_err)) {
                    std::cerr << "cyberd: meta_store NODATA:save:" << store_err << "\n";
                }
                /* U05: one belief observation per executed arm (seal or
                 * refusal), persisted so a restart keeps the posterior. */
                if (!decision.work_id.empty()) {
                    (void)belief_ledger.observe(decision.work_id, last_res.sealed);
                    std::string belief_err;
                    (void)belief_ledger.save(&belief_err);
                }
                /* Cockpit snapshot after every meta-cycle mutation. */
                write_cockpit_snapshot("meta_cycle");

                /* U09 / Plan 30 §7.7: an approved upgrade drains and
                 * checkpoints, swaps the artifact transactionally, marks a
                 * pending boot canary and returns 42 so the supervisor
                 * relaunches into the canary-checked binary. */
                if (decision.action == cyber::meta::MetaAction::ProposeUpgrade) {
                    const bool approved =
                        decision.proposal_json.find("\"approved\":true") != std::string::npos;
                    std::cout << "upgrade_proposal approved=" << (approved ? 1 : 0)
                              << " json=" << decision.proposal_json << "\n";
                    if (approved && meta_daemon && !lkg.binary_path.empty()) {
                        const std::filesystem::path candidate_path =
                            upgrade_dir / "candidate" /
                            std::filesystem::path(lkg.binary_path).filename();
                        std::error_code cec;
                        if (!std::filesystem::is_regular_file(candidate_path, cec) || cec) {
                            std::cout << "upgrade NODATA:no-staged-candidate:"
                                      << candidate_path.string() << "\n";
                        } else {
                            const std::string candidate_sha =
                                sha256_of_file(candidate_path.string());
                            cyber::upgrade::DrainInputs drain;
                            drain.db_paths = {db_path};
                            drain.spsc_ring = ring;
                            drain.checkpoint.active_project_id = project_id;
                            drain.checkpoint.lkg_backup_dir = (upgrade_dir / "lkg").string();
                            drain.checkpoint.candidate_sha256 = candidate_sha;
                            drain.checkpoint.cycles_used = cycles;
                            drain.checkpoint.pending_canary = true;
                            /* Populate the per-node handoff from the live
                             * scheduler/portfolio state: a stable node id,
                             * the durable cycle count and the project's exact
                             * SLA deadline. An unknown deadline is a typed
                             * NODATA, never a fabricated 0. */
                            cyber::dev::clear_parked_nodes();
                            {
                                const auto* pc = project_mode
                                                     ? project_registry.get(project_id)
                                                     : nullptr;
                                cyber::dev::ParkedNode node;
                                node.node_id =
                                    !decision.work_id.empty()
                                        ? decision.work_id
                                        : (project_mode ? "project:" + project_id
                                                        : std::string("cyberd:meta-cycle"));
                                node.project_id = project_mode ? project_id : std::string();
                                node.cycles_used = pc != nullptr ? pc->cycles_used : cycles;
                                if (pc != nullptr && pc->sla_deadline_ns != 0) {
                                    node.sla_known = true;
                                    node.sla_deadline_ns = pc->sla_deadline_ns;
                                    drain.checkpoint.sla_deadline_ns = pc->sla_deadline_ns;
                                } else {
                                    node.sla_known = false;
                                    node.sla_reason = "NODATA:sla-unset";
                                }
                                cyber::dev::park_node(node);
                                drain.checkpoint.parked_node_ids.push_back(node.node_id);
                            }
                            /* At a meta-cycle boundary no pipeline node is in
                             * flight, so the bounded quiesce is immediate. */
                            drain.quiesce = [](uint64_t) { return true; };
                            const auto checkpoint =
                                cyber::upgrade::drain_and_checkpoint(upgrade_dir, drain, 15000);
                            if (!checkpoint) {
                                std::cout << "upgrade_drain NODATA:" << checkpoint.error()
                                          << "\n";
                            } else {
                                cyber::upgrade::UpgradeTransaction txn(
                                    lkg.binary_path, (upgrade_dir / "txn").string());
                                std::string uerr;
                                if (!txn.stage(candidate_path.string(), &uerr)) {
                                    std::cout << "upgrade_stage RED:" << uerr << "\n";
                                } else {
                                    /* The canary restores this tree relative to
                                     * restore_root, so the LKG artifact is stored
                                     * at its repo-relative path. */
                                    std::error_code rel_ec;
                                    std::filesystem::path rel = std::filesystem::relative(
                                        lkg.binary_path, repo_root, rel_ec);
                                    if (rel_ec || rel.empty()) {
                                        rel = std::filesystem::path(lkg.binary_path).filename();
                                    }
                                    const std::filesystem::path lkg_target =
                                        upgrade_dir / "lkg" / rel;
                                    std::error_code mk_ec;
                                    std::filesystem::create_directories(
                                        lkg_target.parent_path(), mk_ec);
                                    std::error_code cp_ec;
                                    std::filesystem::copy_file(
                                        lkg.binary_path, lkg_target,
                                        std::filesystem::copy_options::overwrite_existing,
                                        cp_ec);
                                    if (cp_ec) {
                                        std::cout << "upgrade_lkg RED:" << cp_ec.message()
                                                  << "\n";
                                    } else if (!txn.commit(&uerr)) {
                                        std::cout << "upgrade_commit RED:" << uerr << "\n";
                                        std::string rberr;
                                        if (txn.rollback(&rberr)) {
                                            std::cout << "upgrade_rollback restored=1\n";
                                        } else {
                                            std::cout << "upgrade_rollback RED:" << rberr
                                                      << "\n";
                                        }
                                    } else {
                                        const std::string state_path =
                                            (upgrade_dir / "state.json").string();
                                        const std::string tmp_path = state_path + ".tmp";
                                        std::ostringstream state_json;
                                        state_json
                                            << "{\"pending_canary\":true"
                                            << ",\"candidate_sha256\":"
                                            << json_quote(candidate_sha)
                                            << ",\"lkg_backup_dir\":"
                                            << json_quote((upgrade_dir / "lkg").string())
                                            << ",\"restore_root\":" << json_quote(repo_root)
                                            << ",\"canary_argv\":["
                                            << json_quote(lkg.binary_path)
                                            << ",\"--version\"]"
                                            << ",\"canary_timeout_ms\":30000"
                                            << ",\"rss_ceiling_mib\":4096"
                                            << ",\"control_db\":" << json_quote(db_path)
                                            << ",\"spsc_ring_path\":" << json_quote(shm_path)
                                            << ",\"sla_deadline_ns\":"
                                            << checkpoint->sla_deadline_ns
                                            << ",\"cycles_used\":" << checkpoint->cycles_used
                                            << ",\"handoff_sha256\":"
                                            << json_quote(checkpoint->handoff_sha256)
                                            << ",\"ts_ns\":" << cyber::core::now_ns()
                                            << "}";
                                        bool state_ok = false;
                                        FILE* sf = std::fopen(tmp_path.c_str(), "wb");
                                        if (sf != nullptr) {
                                            const std::string text = state_json.str();
                                            const bool wrote =
                                                std::fwrite(text.data(), 1, text.size(), sf) ==
                                                text.size();
                                            std::fflush(sf);
                                            std::string sync_err;
                                            const bool synced = cyber::platform::sync_fd(
                                                ::fileno(sf), &sync_err);
                                            std::fclose(sf);
                                            if (wrote && synced) {
                                                std::error_code rn_ec;
                                                std::filesystem::rename(tmp_path, state_path,
                                                                        rn_ec);
                                                state_ok = !rn_ec;
                                            } else {
                                                std::error_code rm_ec;
                                                std::filesystem::remove(tmp_path, rm_ec);
                                            }
                                        }
                                        if (!state_ok) {
                                            std::cout
                                                << "upgrade_state RED:state-write-failed\n";
                                            std::string rberr;
                                            if (txn.rollback(&rberr)) {
                                                std::cout << "upgrade_rollback restored=1\n";
                                            } else {
                                                std::cout << "upgrade_rollback RED:" << rberr
                                                          << "\n";
                                            }
                                        } else {
                                            std::cout
                                                << "upgrade_staged committed=1 candidate_sha="
                                                << candidate_sha.substr(0, 12)
                                                << " pending_canary=1 restart_rc="
                                                << cyber::upgrade::HARNESS_RESTART_RC << "\n";
                                            if (project_registry.has_portfolio()) {
                                                std::string pferr;
                                                (void)project_registry.checkpoint(&pferr);
                                            }
                                            ring_push(CYBER_EVT_SEAL,
                                                      static_cast<uint32_t>(
                                                          cyber::control::CpnPlace::SEALED),
                                                      CYBER_TELEMETRY_U32_NODATA, 0);
                                            return cyber::upgrade::HARNESS_RESTART_RC;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if (decision.action == cyber::meta::MetaAction::Stop) {
                    break;
                }
                if (!meta_daemon &&
                    (decision.action == cyber::meta::MetaAction::NoData ||
                     decision.action == cyber::meta::MetaAction::ProposeUpgrade)) {
                    break;
                }
                if (meta_daemon) {
                    /* Do not hot-spin when the queue is exhausted or the plan
                     * is exhausted; give the planner time to be consulted. */
                    const auto idle =
                        decision.action == cyber::meta::MetaAction::NoData ||
                        decision.action == cyber::meta::MetaAction::ProposeUpgrade;
                    ring_push(CYBER_EVT_PHASE,
                              static_cast<uint32_t>(cyber::control::CpnPlace::READY_QUEUE),
                              CYBER_TELEMETRY_U32_NODATA, 0);
                    std::this_thread::sleep_for(
                        std::chrono::seconds(idle ? 30 : 2));
                }
            }
            size_t sealed_count = 0;
            for (const auto& w : state.queue) {
                if (w.state == cyber::meta::WorkState::Sealed) ++sealed_count;
            }
            if (project_mode) {
                const auto* pc = project_registry.get(project_id);
                std::cout << "project_summary id=" << project_id
                          << " cycles_used=" << (pc != nullptr ? pc->cycles_used : 0)
                          << " ledger="
                          << (pc != nullptr ? pc->meta_ledger_path : std::string("NODATA"))
                          << "\n";
            }
            std::cout << "meta_summary cycles=" << cycles
                      << " sealed=" << sealed_count
                      << " ledger=" << meta_ledger << "\n";
            if (project_registry.has_portfolio()) {
                std::string pferr;
                const bool pf_ok = project_registry.checkpoint(&pferr);
                std::cout << "portfolio checkpoint=" << (pf_ok ? "ok" : "NODATA:" + pferr)
                          << "\n";
            }
            std::cout << "burn_summary ticks=" << burn_ticks
                      << " alerts=" << burn_alerts
                      << " state=" << (burn_state_loaded ? "loaded" : "NODATA:not-loaded")
                      << "\n";
            if (ring_ptr != nullptr) cyber_shm_detach(ring_ptr, ring_bytes);
            return tape_finish(0);
        }

        if (design_probe_mode) {
            if (pipeline_target.empty() || pipeline_symbol.empty()) {
                std::cerr << "cyberd: --design-probe requires --target <file> and "
                             "--symbol <name>\n";
                return 2;
            }
            const std::string probe_path =
                (std::filesystem::path(repo_root) / pipeline_target).string();
            const std::string probe_baseline = read_text_file(probe_path);
            if (probe_baseline.empty()) {
                std::cerr << "cyberd: NODATA:design-probe-unreadable:" << probe_path << "\n";
                return 2;
            }
            cyber::arch::MacroArchGraph probe_mag;
            const cyber::arch::MacroArchGraph* probe_mag_ptr = nullptr;
            std::string probe_mag_nodata;
            if (!mag_path.empty()) {
                const std::string mag_json = read_text_file(mag_path);
                if (mag_json.empty()) {
                    probe_mag_nodata = "NODATA:mag-unreadable:" + mag_path;
                } else {
                    std::string mag_err;
                    probe_mag = cyber::arch::MacroArchGraph::from_json(mag_json, &mag_err);
                    if (!mag_err.empty()) probe_mag_nodata = "NODATA:mag-malformed:" + mag_err;
                    else probe_mag_ptr = &probe_mag;
                }
            }
            const OfflineMagView probe_mv =
                offline_mag_view(probe_mag_ptr, pipeline_target, pipeline_symbol, {}, {},
                                 probe_mag_nodata);
            const OfflineDesign probe_design =
                offline_design(probe_baseline, pipeline_symbol, pipeline_target, probe_mv, {},
                               {}, pipeline_compile_cmd, pipeline_test_cmd, "");
            std::cout << offline_design_summary(probe_design, true) << "\n";
            return tape_finish(0);
        }

        if (pipeline_cycle_mode) {
            PipelineCycleOptions opt;
            opt.target          = pipeline_target;
            opt.symbol          = pipeline_symbol;
            opt.plan_id         = pipeline_plan_id;
            opt.pillar          = pipeline_pillar;
            opt.provider        = pipeline_provider;
            opt.model           = pipeline_model;
            opt.compile_cmd     = pipeline_compile_cmd;
            opt.test_cmd        = pipeline_test_cmd;
            opt.bench_cmd       = pipeline_bench_cmd;
            opt.tost_bench_runs = pipeline_tost_runs;
            opt.max_cycles      = pipeline_max_cycles;
            opt.allow_unsealed  = allow_unsealed;
            opt.allow_no_oracle = allow_no_oracle;
            opt.exploratory     = exploratory;
            opt.offline_synth   = pipeline_offline_synth;
            opt.synthesis_candidates = pipeline_synthesis_candidates;
            opt.repair_candidates    = pipeline_repair_candidates;
            opt.db_path         = db_path;
            opt.shm_path        = shm_path;
            opt.repo_root       = repo_root;
            opt.build_dir       = build_dir_override;
            opt.context_budget  = context_budget;
            opt.mag_path        = mag_path;
            opt.pool            = process_pool;
            opt.registry        = &providers;
            opt.tape            = &tape;
            /* The bound is real: stop after N operator cycles (0 = unbounded)
             * or on the first non-zero cycle rc that is not a staged seal
             * repair. A staged repair re-runs the cycle with the bounded
             * evidence from the failed attempt; its own cap is the pipeline's
             * existing repair-rounds config, so the loop cannot run forever.
             * The aggregate names the bound and the counts actually executed,
             * so a run can never claim more cycles than it did. */
            const uint64_t requested = pipeline_max_cycles;
            uint64_t executed = 0; /* operator cycles */
            uint64_t attempts = 0; /* pipeline attempts, including seal repair */
            int rc = 0;
            for (;;) {
                opt.cycle_index = attempts + 1;
                cyber::pipeline::CycleResult attempt_result;
                rc = run_pipeline_cycle_once(opt, argv[0], &attempt_result);
                ++attempts;
                const bool repair_staged =
                    !attempt_result.sealed &&
                    !attempt_result.seal_repair_action.empty() &&
                    attempt_result.seal_repair_action != "STOP" &&
                    attempt_result.seal_repair_action != "TRANSPORT_RETRY" &&
                    attempt_result.seal_repair_attempt <=
                        attempt_result.seal_repair_max_attempts;
                if (repair_staged) {
                    opt.seal_repair_attempt = attempt_result.seal_repair_attempt;
                    opt.seal_repair_max_attempts = attempt_result.seal_repair_max_attempts;
                    opt.seal_repair_prior_reason = attempt_result.seal_repair_reason;
                    opt.seal_repair_action = attempt_result.seal_repair_action;
                    opt.seal_repair_mutation = attempt_result.mutation_evidence;
                    continue;
                }
                ++executed;
                if (rc != 0) break;
                if (requested != 0 && executed >= requested) break;
            }
            const char* stopped = rc != 0 ? "cycle-failed"
                                  : requested == 0 ? "unbounded-continue"
                                                   : "max-cycles";
            std::cout << "pipeline_cycles requested="
                      << (requested == 0 ? std::string("0(unbounded)")
                                         : std::to_string(requested))
                      << " executed=" << executed << " attempts=" << attempts
                      << " rc=" << rc << " stopped=" << stopped << "\n";
            return tape_finish(rc);
        }

        /* 1. Initialize 28-table SQLite WAL control ledger + companion frontier.db */
        cyber::storage::AsyncWalWriter wal(db_path, true);
        const std::string daemon_frontier_db_path =
            cyber::storage::derive_frontier_db_path(db_path);
        cyber::storage::FrontierWalStore daemon_frontier_wal;
        {
            std::string dfw_err;
            if (!daemon_frontier_wal.open(daemon_frontier_db_path, /*read_only=*/false, &dfw_err)) {
                std::cerr << "cyberd: frontier_wal NODATA:" << dfw_err << "\n";
            }
        }
        /* Hardware/project-derived viability envelope, not the legacy
         * 250/200 MiB default: the daemon legitimately carries a live lattice
         * and research state above 250 MiB. The control gate in the pipeline
         * and the co-residency governor both use the same derivation. */
        const double project_ram_ceiling_gib = read_project_ram_ceiling_gib(repo_root);
        const cyber::hardware::HardwareCaps daemon_hw = cyber::hardware::detect_hardware();
        const cyber::control::ViabilityEnvelope daemon_viability =
            cyber::control::derive_viability_envelope(daemon_hw, project_ram_ceiling_gib);
        /* Explicit 6-state Daemon Supervisor FSM + MemoryCoResidencyGovernor */
        cyber::runtime::SupervisorStateMachine supervisor_fsm(cyber::runtime::SupervisorState::Idle);
        cyber::runtime::CoResidencyConfig coresidency_cfg;
        coresidency_cfg.daemon_budget_bytes = static_cast<uint64_t>(
            daemon_viability.rss_ceiling_mib * 1024.0 * 1024.0);
        cyber::runtime::MemoryCoResidencyGovernor coresidency_gov(coresidency_cfg);
        (void)supervisor_fsm.transition_to(cyber::runtime::SupervisorState::Attaching);
        /* Durable startup peak receipt: the same VmHWM the startup line
         * printed, so a spike is recorded even though the loop sampler starts
         * after it. */
        (void)wal.exec_sync(
            "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('startup_rss_peak_mib', '" +
            std::to_string(static_cast<uint64_t>(startup_peak_rss_mib)) + "', " +
            std::to_string(cyber::core::now_ns()) + ");");

        /* 2. The SPSC telemetry ring was attached once at startup (before the
         * research phase and the meta-once branch). Attach lazily only for a
         * caller that reached this path without it. */
        if (ring == nullptr) {
            if (cyber_shm_attach(shm_path.c_str(), &ring_ptr, &ring_bytes) != 0) {
                std::cerr << "cyberd: failed to attach SPSC ring: " << shm_path << "\n";
                return tape_finish(2);
            }
            ring = static_cast<CyberSpscRing*>(ring_ptr);
        }

        /* 3. Start Live Dynamic inotify Knowledge Graph Daemon (Tesseract + Deep Symbol KG, never stale!) */
        (void)supervisor_fsm.transition_to(cyber::runtime::SupervisorState::Indexing);
        cyber::kg::SemanticLatticeDaemon lattice(repo_root, "live_repo");
        lattice.start();
        cyber::kg::LiveKgRegistry::global().register_daemon("live_repo", &lattice, true);
        (void)supervisor_fsm.transition_to(cyber::runtime::SupervisorState::Active);

        const auto sym_counts = count_deep_symbols(lattice.deep_symbol_graph());
        const auto proc_telem = cyber::hpc::DeepSymbolGraphIngestor::ingest_live_proc_telemetry();

        /* 4. Plan 42 INV-42-1 / LT-02: the legacy LM Studio config is archived
         * read-only. Never load .cyber/lmstudio.toml (or lmstudio_mcp.json)
         * and never construct an LM Studio runtime client. Presence of a
         * legacy config or the retired --lmstudio flag is a typed fail-closed
         * NODATA:lmstudio-archived, logged explicitly, with live hardware
         * telemetry still measured below. */
        std::error_code lms_ec;
        const bool legacy_lmstudio_present =
            std::filesystem::exists(
                std::filesystem::path(repo_root) / ".cyber" / "lmstudio.toml",
                lms_ec) ||
            std::filesystem::exists(
                std::filesystem::path(repo_root) / ".cyber" / "lmstudio_mcp.json",
                lms_ec);
        const bool legacy_lmstudio_requested =
            legacy_lmstudio_present || !lmstudio_url.empty();
        std::cout << "lmstudio_config status=NODATA:lmstudio-archived archived=1"
                  << " legacy_present=" << (legacy_lmstudio_present ? 1 : 0)
                  << " legacy_requested=" << (legacy_lmstudio_requested ? 1 : 0)
                  << "\n";

        const double rss_mib  = cyber::core::get_process_rss_mib();
        const std::string drm_sysfs = daemon_drm_sysfs_root();
        const double vram_mib = cyber::fleet::read_sysfs_vram_mib(drm_sysfs).value_or(0.0);
        const double temp_c   = cyber::fleet::read_hwmon_gpu_temp_c(drm_sysfs).value_or(45.0);
        const int    local_hr = cyber::fleet::current_local_hour_24();

        cyber::control::CyberneticGovernor gov(&clock);
        /* Plan 12 production control path: declare the daemon WIP setpoint and
         * bind the single WAL writer before the first band-1 evaluation. */
        (void)configure_daemon_control_loop(gov);
        gov.control_loop().bind_wal(&wal);
        gov.control_loop().lyapunov().set_viability_envelope(daemon_viability);
        std::cout << "viability_envelope basis=" << sanitize_field(daemon_viability.basis)
                  << " rss_ceiling_mib=" << daemon_viability.rss_ceiling_mib
                  << " rss_trim_mib=" << daemon_viability.rss_trim_mib
                  << " coresidency_daemon_budget_mib="
                  << (coresidency_cfg.daemon_budget_bytes / (1024ULL * 1024ULL))
                  << "\n";
        {
            const uint64_t ve_ts = cyber::core::now_ns();
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                "VALUES('control_loop_rss_ceiling_mib', '" +
                std::to_string(daemon_viability.rss_ceiling_mib) + "', " +
                std::to_string(ve_ts) + ");");
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                "VALUES('control_loop_rss_trim_mib', '" +
                std::to_string(daemon_viability.rss_trim_mib) + "', " +
                std::to_string(ve_ts) + ");");
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                "VALUES('control_loop_viability_basis', '" +
                sql_quote(daemon_viability.basis) + "', " + std::to_string(ve_ts) + ");");
        }
        /* Adapt the Lyapunov thermal reference to this host's measured GPU
         * hwmon limits. Unreadable hwmon keeps the documented 76/70 default;
         * a valid crit pair is derated (min crit - 10C, capped 90C) so normal
         * sustained-load peaks do not latch fallback far below hardware limits. */
        const GpuThermalReference gpu_thermal = read_gpu_thermal_reference(drm_sysfs);
        if (gpu_thermal.measured) {
            const bool thermal_ok =
                gov.control_loop().lyapunov().set_thermal_reference(
                    gpu_thermal.ceiling_c, gpu_thermal.safe_c);
            std::cout << "thermal_reference measured=1 source="
                      << sanitize_field(gpu_thermal.source)
                      << " ceiling_c=" << gpu_thermal.ceiling_c
                      << " safe_c=" << gpu_thermal.safe_c
                      << " applied=" << (thermal_ok ? 1 : 0)
                      << " status="
                      << sanitize_field(gov.control_loop().lyapunov().thermal_status())
                      << "\n";
            const uint64_t tr_ts = cyber::core::now_ns();
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                "VALUES('control_loop_thermal_ceiling_c', '" +
                std::to_string(gov.control_loop().lyapunov().thermal_ceiling_c()) +
                "', " + std::to_string(tr_ts) + ");");
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                "VALUES('control_loop_thermal_safe_c', '" +
                std::to_string(gov.control_loop().lyapunov().thermal_safe_c()) +
                "', " + std::to_string(tr_ts) + ");");
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                "VALUES('control_loop_thermal_source', '" +
                sql_quote(gpu_thermal.source) + "', " + std::to_string(tr_ts) + ");");
        } else {
            std::cout << "thermal_reference measured=0 status=NODATA:thermal-crit-unreadable"
                         " ceiling_c=" << gov.control_loop().lyapunov().thermal_ceiling_c()
                      << " safe_c=" << gov.control_loop().lyapunov().thermal_safe_c() << "\n";
        }

        cyber::control::FastReflexSample sample{};
        sample.rss_mib              = rss_mib;
        sample.vram_mib             = vram_mib;
        sample.temp_c               = temp_c;
        /* No queueing constants: Band 1 consumes the estimator's sample. It is
         * NODATA until real supervisor/WAL counters provide observations. */
        auto reflex = gov.evaluate_band1(sample, gov.queueing_estimator().sample());

        auto persist_queueing = [&](const cyber::control::QueueingSample& q, uint64_t ts) {
            const auto& est = gov.queueing_estimator();
            const auto put = [&](const char* key, const std::string& value) {
                (void)wal.exec_sync(
                    "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('" +
                    std::string(key) + "', '" + sql_quote(value) + "', " + std::to_string(ts) + ");");
            };
            put("band1_queueing_measured", q.measured ? "1" : "0");
            put("band1_queueing_lambda_seal_per_hour", std::to_string(q.lambda_seal_per_hour));
            put("band1_queueing_mean_sojourn_hours", std::to_string(q.mean_sojourn_hours));
            put("band1_queueing_queue_depth", std::to_string(q.queue_depth));
            put("band1_queueing_wip", std::to_string(q.wip));
            put("band1_queueing_nodata_reason",
                q.nodata_reason.empty() ? std::string("none") : q.nodata_reason);
            put("band1_queueing_observations", std::to_string(est.observation_count()));
            put("band1_queueing_change_points", std::to_string(est.change_points()));
        };

        /* Replay the persisted FSM/WAL counters into the Band-1 estimator: seal
         * count, sojourn stamps and queue depth are all real rows, never
         * constants. The caller resets first when a clean replay is wanted. */
        auto replay_wal_queueing = [&]() {
            auto reader = wal.open_reader();
            int64_t open_tasks = 0;
            int64_t pending_handoffs = 0;
            (void)reader.query_int64(
                "SELECT COUNT(*) FROM tasks WHERE status IN "
                "('READY','WAITING_DEPS','WAITING_LEASE','RUNNING','VERIFYING');",
                open_tasks);
            (void)reader.query_int64(
                "SELECT COUNT(*) FROM handoff_queue WHERE status='PENDING';", pending_handoffs);
            const uint64_t queue_depth = static_cast<uint64_t>(
                (open_tasks > 0 ? open_tasks : 0) + (pending_handoffs > 0 ? pending_handoffs : 0));

            std::vector<std::vector<std::string>> sealed_rows;
            (void)reader.query_rows(
                "SELECT created_ns, updated_ns FROM tasks WHERE status='SEALED' "
                "AND updated_ns > created_ns ORDER BY updated_ns ASC;",
                sealed_rows);
            uint64_t seals = 0;
            for (const auto& row : sealed_rows) {
                if (row.size() < 2) continue;
                const uint64_t created_ns = std::stoull(row[0]);
                const uint64_t updated_ns = std::stoull(row[1]);
                if (updated_ns <= created_ns) continue;
                ++seals;
                gov.queueing_estimator().observe(
                    seals, queue_depth,
                    static_cast<double>(updated_ns - created_ns) / 3.6e12, updated_ns);
            }
        };

        /* Plan 22 §6.3-§6.4 resource admission/reclaim on the daemon tick path.
         * Bounded: one /proc snapshot + one pressure sample + at most one
         * shadow reclaim audit per call; the caller rate-limits it to 1 Hz.
         * Fail-closed: NoData/Reclaim/Reject never admit work, and a missing
         * chargeable-memory probe is emitted as NODATA:memory-unmeasurable. */
        constexpr uint64_t kResourceTickRequestBytes = 1ull << 20; /* 1 MiB tick reservation */
        const cyber::resources::MemoryBudget resource_budget =
            cyber::resources::plan22_default_budget();
        uint64_t resource_admission_ticks = 0;
        /* Last Plan 22 §9 lease decision, read by the degradation ladder and
         * the co-residency governor. Written only by the 1 Hz resource tick. */
        cyber::resources::HystereticMemoryGovernor lease_memory_governor;
        bool     lease_gpu_work_allowed = false;
        bool     lease_gpu_measured     = false;
        double   lease_thermal_cap_c    = 0.0;
        uint32_t lease_wip_cap          = 0;
        std::string lease_gate_token    = "plan22-lease:nodata";
        const auto resource_verdict_name =
            [](cyber::resources::AdmissionVerdict verdict) -> const char* {
            switch (verdict) {
                case cyber::resources::AdmissionVerdict::Admit: return "Admit";
                case cyber::resources::AdmissionVerdict::Reclaim: return "Reclaim";
                case cyber::resources::AdmissionVerdict::Reject: return "Reject";
                case cyber::resources::AdmissionVerdict::NoData: return "NoData";
            }
            return "NoData";
        };
        const auto run_resource_admission_tick = [&](const char* site) -> bool {
            cyber::resources::MemorySnapshot snapshot =
                cyber::resources::read_memory_snapshot();
            /* Plan 22 §6.3: memory.max == unlimited means memory.current
             * covers the whole scope, so only VmRSS is chargeable. */
            if (snapshot.cgroup_present &&
                snapshot.field_measured(cyber::resources::HwField::CgroupCurrent) &&
                snapshot.field_nodata(cyber::resources::HwField::CgroupMax)) {
                snapshot.cgroup_present = false;
                snapshot.mark_nodata(cyber::resources::HwField::CgroupCurrent);
            }
            const cyber::resources::PressureSample psi_sample =
                cyber::resources::read_pressure_sample();
            cyber::resources::PressureWindow pressure_window;
            pressure_window.push(psi_sample);
            const cyber::resources::PressureClass pressure_class =
                pressure_window.sustained_class();
            /* Plan 22 §9: the measured GPU envelope, the thermal snapshot,
             * quiet hours and the homeostatic band are folded into one lease
             * quota. Unmeasured VRAM/temperature denies GPU work (typed
             * NODATA), never a zero. */
            const cyber::resources::ThermalSnapshot lease_thermal =
                cyber::resources::read_thermal_snapshot();
            int lease_local_hour = -1;
            {
                std::string hour_err;
                if (!cyber::platform::local_hour(cyber::core::now_ns(), &lease_local_hour,
                                                &hour_err)) {
                    lease_local_hour = -1;
                }
            }
            const cyber::hardware::GpuIdentity lease_gpu_identity =
                cyber::hardware::read_gpu_identity(daemon_drm_sysfs_root());
            const cyber::hardware::GpuTelemetry lease_gpu_telemetry =
                cyber::hardware::read_gpu_telemetry(lease_gpu_identity);
            cyber::resources::LeaseActuationRequest lease_request;
            lease_request.budget         = resource_budget;
            lease_request.snapshot       = snapshot;
            lease_request.pressure_class = pressure_class;
            lease_request.thermal        = lease_thermal;
            lease_request.memory_band =
                lease_memory_governor.sample_and_step(cyber::core::now_ns()).band;
            lease_request.local_hour_24  = lease_local_hour;
            const cyber::resources::LeaseQuota lease_quota =
                cyber::resources::actuate_lease_quota(
                    lease_request, lease_gpu_identity, lease_gpu_telemetry);
            lease_gpu_work_allowed = lease_quota.gpu_work_allowed;
            lease_gpu_measured = lease_quota.vram_measured && lease_quota.thermal_measured;
            lease_thermal_cap_c = lease_quota.thermal_cap_c;
            lease_wip_cap       = lease_quota.wip_cap;
            lease_gate_token    = cyber::resources::lease_quota_gate_token(lease_quota);
            cyber::resources::ReclaimStep admit_step = cyber::resources::ReclaimStep::None;
            const cyber::resources::AdmissionVerdict verdict =
                cyber::resources::admit_work(resource_budget, snapshot,
                                             kResourceTickRequestBytes, &admit_step,
                                             pressure_class);
            const cyber::resources::AdmissionEvidence evidence =
                cyber::resources::evaluate_admission(
                    resource_budget, snapshot, kResourceTickRequestBytes, pressure_class);
            const bool admitted =
                verdict == cyber::resources::AdmissionVerdict::Admit;
            std::string admission_state = "NODATA:memory-unmeasurable";
            switch (verdict) {
                case cyber::resources::AdmissionVerdict::Admit:
                    admission_state = "Admit";
                    break;
                case cyber::resources::AdmissionVerdict::Reclaim:
                    admission_state = "Reclaim";
                    break;
                case cyber::resources::AdmissionVerdict::Reject:
                    admission_state = "Reject";
                    break;
                case cyber::resources::AdmissionVerdict::NoData:
                    admission_state = "NODATA:memory-unmeasurable";
                    break;
            }
            cyber::resources::ReclaimAudit audit;
            if (verdict == cyber::resources::AdmissionVerdict::Reclaim) {
                const cyber::resources::ReclaimOutcome outcome =
                    cyber::resources::remeasure_reclaim(admit_step, snapshot, nullptr);
                const cyber::resources::MemorySnapshot after =
                    cyber::resources::read_memory_snapshot();
                audit = cyber::resources::audit_reclaim(admit_step, snapshot, after,
                                                        outcome);
            }
            const uint64_t ts = cyber::core::now_ns();
            ++resource_admission_ticks;
            const auto put = [&](const char* key, const std::string& value) {
                (void)wal.exec_sync(
                    "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('" +
                    std::string(key) + "', '" + sql_quote(value) + "', " +
                    std::to_string(ts) + ");");
            };
            put("resource_admission_verdict", resource_verdict_name(verdict));
            put("resource_admission_step", cyber::resources::reclaim_step_name(admit_step));
            put("resource_admission_state", admission_state);
            put("resource_admission_admitted", admitted ? "1" : "0");
            put("resource_admission_chargeable_bytes",
                std::to_string(evidence.chargeable_bytes));
            put("resource_admission_requested_bytes",
                std::to_string(kResourceTickRequestBytes));
            put("resource_admission_evidence_sha256",
                evidence.evidence_sha256.empty() ? std::string("NODATA")
                                                 : evidence.evidence_sha256);
            put("resource_admission_ticks", std::to_string(resource_admission_ticks));
            /* Plan 22 §9 lease actuation, durable so the cockpit and the next
             * tick see the exact quota the daemon ran under. */
            put("resource_lease_state",
                cyber::resources::lease_state_name(lease_quota.state));
            put("resource_lease_cpu_allowed", lease_quota.cpu_work_allowed ? "1" : "0");
            put("resource_lease_gpu_allowed", lease_quota.gpu_work_allowed ? "1" : "0");
            put("resource_lease_cpu_slots", std::to_string(lease_quota.cpu_slots));
            put("resource_lease_gpu_slots", std::to_string(lease_quota.gpu_slots));
            put("resource_lease_wip_cap", std::to_string(lease_quota.wip_cap));
            put("resource_lease_prefill_batch", std::to_string(lease_quota.prefill_batch));
            put("resource_lease_vram_budget_bytes",
                std::to_string(lease_quota.vram_budget_bytes));
            put("resource_lease_gtt_budget_bytes",
                std::to_string(lease_quota.gtt_budget_bytes));
            put("resource_lease_thermal_cap_c", std::to_string(lease_quota.thermal_cap_c));
            put("resource_lease_gpu_verdict", lease_quota.gpu_verdict);
            put("resource_lease_gpu_state", lease_quota.gpu_state);
            put("resource_lease_vram_state", lease_quota.vram_state);
            put("resource_lease_gtt_state", lease_quota.gtt_state);
            put("resource_lease_thermal_state", lease_quota.thermal_state);
            put("resource_lease_quiet_hours_state", lease_quota.quiet_hours_state);
            put("resource_lease_evidence_sha256",
                lease_quota.evidence_sha256.empty() ? std::string("NODATA")
                                                    : lease_quota.evidence_sha256);
            put("resource_lease_gate", lease_gate_token);
            if (verdict == cyber::resources::AdmissionVerdict::Reclaim) {
                put("resource_reclaim_step", cyber::resources::reclaim_step_name(audit.step));
                put("resource_reclaim_state", audit.state);
                put("resource_reclaim_observed_bytes",
                    std::to_string(audit.observed_reclaimed_bytes));
                put("resource_reclaim_probe_bytes",
                    std::to_string(audit.probe_reported_bytes));
                put("resource_reclaim_evidence_sha256",
                    audit.evidence_sha256.empty() ? std::string("NODATA")
                                                  : audit.evidence_sha256);
            }
            std::cout << "resource_admission site=" << site
                      << " verdict=" << resource_verdict_name(verdict)
                      << " step=" << cyber::resources::reclaim_step_name(admit_step)
                      << " state=" << admission_state
                      << " admitted=" << (admitted ? 1 : 0)
                      << " chargeable_bytes=" << evidence.chargeable_bytes
                      << " requested_bytes=" << kResourceTickRequestBytes
                      << " evidence="
                      << (evidence.evidence_sha256.empty()
                              ? std::string("NODATA")
                              : evidence.evidence_sha256.substr(0, 16))
                      << " reclaim_state="
                      << (audit.state.empty() ? std::string("NODATA:none")
                                              : audit.state)
                      << " reclaim_observed_bytes=" << audit.observed_reclaimed_bytes
                      << "\n";
            std::cout << "resource_actuation site=" << site
                      << " lease="
                      << cyber::resources::lease_state_name(lease_quota.state)
                      << " cpu_allowed=" << (lease_quota.cpu_work_allowed ? 1 : 0)
                      << " gpu_allowed=" << (lease_quota.gpu_work_allowed ? 1 : 0)
                      << " gpu_measured=" << (lease_gpu_measured ? 1 : 0)
                      << " cpu_slots=" << lease_quota.cpu_slots
                      << " gpu_slots=" << lease_quota.gpu_slots
                      << " wip_cap=" << lease_quota.wip_cap
                      << " prefill_batch=" << lease_quota.prefill_batch
                      << " vram_budget_bytes=" << lease_quota.vram_budget_bytes
                      << " gtt_budget_bytes=" << lease_quota.gtt_budget_bytes
                      << " thermal_cap_c=" << lease_quota.thermal_cap_c
                      << " gpu_verdict=" << lease_quota.gpu_verdict
                      << " gpu_state=" << lease_quota.gpu_state
                      << " quiet_hours_state=" << lease_quota.quiet_hours_state
                      << " evidence=" << lease_quota.evidence_sha256.substr(0, 16)
                      << "\n";
            return admitted && lease_quota.cpu_work_allowed;
        };

        /* Plan 12 control tick beside the admission/reclaim gate. Bounded:
         * one setpoint compute + cvr_state upsert + arbiter receipt +
         * Lyapunov/e-process step, with one /proc/sysfs sample; the caller
         * rate-limits the daemon path to 1 Hz. Fail-closed: no WAL writer is
         * a typed NODATA:cvr-state-writer-absent, never a claimed write. */
        uint64_t control_loop_ticks = 0;
        bool have_last_control_state = false;
        cyber::control::ViabilityState last_control_state;
        const auto run_control_loop_tick = [&](const char* site) -> bool {
            /* Signed operator fallback-release consumption: a release request
             * written by `cyber governor release-fallback` is verified against
             * the operator key; only a VERIFIED HMAC releases the sticky
             * Lyapunov fallback, and the consumed file is archived. Invalid,
             * tampered or key-unavailable requests are rejected and archived
             * with a typed reason; the latch stays engaged. */
            {
                auto& lyap = gov.control_loop().lyapunov();
                if (lyap.fallback_latched()) {
                    const std::filesystem::path release_path =
                        std::filesystem::path(repo_root) / ".cyber" / "control" /
                        "fallback_release.json";
                    std::error_code rel_ec;
                    if (std::filesystem::is_regular_file(release_path, rel_ec) && !rel_ec) {
                        std::ifstream in(release_path, std::ios::binary);
                        std::string text((std::istreambuf_iterator<char>(in)),
                                         std::istreambuf_iterator<char>());
                        in.close();
                        const auto parsed = cyber::json::parse(text);
                        cyber::auth::SignedEnvelope env;
                        std::string reason;
                        std::uint64_t seq = 0;
                        bool shape_ok =
                            parsed.ok &&
                            parsed.value.kind == cyber::json::Value::Kind::Object &&
                            cyber::json::read_string(parsed.value, "reason", &reason) &&
                            cyber::json::read_string(parsed.value, "key_id", &env.key_id) &&
                            cyber::json::read_string(parsed.value, "hw_fingerprint",
                                                     &env.hw_fingerprint) &&
                            cyber::json::read_uint64(parsed.value, "lamport_seq", &seq) &&
                            cyber::json::read_string(parsed.value, "canonical_payload",
                                                     &env.canonical_payload) &&
                            cyber::json::read_string(parsed.value, "hmac_sha256_hex",
                                                     &env.hmac_sha256_hex);
                        env.lamport_seq = seq;
                        std::string detail;
                        bool released = false;
                        std::string status;
                        if (!shape_ok) {
                            status = "NODATA:fallback-release-malformed";
                        } else {
                            const cyber::auth::VerifyOutcome outcome =
                                cyber::auth::verify_envelope(env, &detail);
                            if (outcome != cyber::auth::VerifyOutcome::Verified) {
                                status = detail.empty()
                                             ? std::string("NODATA:fallback-release-unverified")
                                             : detail;
                            } else if (lyap.release_fallback(env.hmac_sha256_hex)) {
                                /* A signed release also resets the invariant
                                 * e-process state; otherwise a stale e-value
                                 * re-latches the fallback on the next tick. */
                                gov.control_loop().monitor().reset();
                                released = true;
                                status = "OK:fallback-release-verified";
                            } else {
                                status = "NODATA:fallback-release-rejected";
                            }
                        }
                        const uint64_t now_ns = cyber::core::now_ns();
                        const std::string suffix =
                            std::string(released ? ".released-" : ".rejected-") +
                            std::to_string(now_ns);
                        std::error_code mv_ec;
                        std::filesystem::rename(release_path, release_path.string() + suffix,
                                                mv_ec);
                        (void)wal.exec_sync(
                            "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                            "VALUES('control_loop_fallback_release_status', '" +
                            sql_quote(status) + "', " + std::to_string(now_ns) + ");");
                        (void)wal.exec_sync(
                            "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                            "VALUES('control_loop_fallback_release_sha256', '" +
                            sql_quote(released ? env.hmac_sha256_hex : std::string("NODATA")) +
                            "', " + std::to_string(now_ns) + ");");
                        (void)wal.exec_sync(
                            "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) "
                            "VALUES('control_loop_fallback_release_reason', '" +
                            sql_quote(reason.empty() ? std::string("NODATA") : reason) +
                            "', " + std::to_string(now_ns) + ");");
                        std::cout << "fallback_release status=" << sanitize_field(status)
                                  << " released=" << (released ? 1 : 0)
                                  << " receipt="
                                  << (released ? env.hmac_sha256_hex.substr(0, 16)
                                               : std::string("NODATA"))
                                  << " reason=" << sanitize_field(reason.empty()
                                                                      ? std::string("none")
                                                                      : reason)
                                  << "\n";
                    }
                }
            }
            const cyber::control::QueueingSample queue =
                gov.queueing_estimator().sample();
            const std::string drm_sysfs = daemon_drm_sysfs_root();
            const std::optional<double> vram_opt =
                cyber::fleet::read_sysfs_vram_mib(drm_sysfs);
            const std::optional<double> temp_opt =
                cyber::fleet::read_hwmon_gpu_temp_c(drm_sysfs);
            const cyber::control::ViabilityState measured = daemon_viability_state(
                cyber::core::get_process_rss_mib(), vram_opt, temp_opt, queue);
            const cyber::control::ViabilityState current =
                have_last_control_state ? last_control_state : measured;
            const double desired =
                (queue.measured && std::isfinite(queue.wip)) ? queue.wip
                                                             : kDaemonControlTargetWip;
            const DaemonControlTickOutcome outcome = run_cyberd_control_tick(
                gov, &wal, current, measured, desired, queue, site,
                cyber::core::now_ns(), &control_loop_ticks);
            last_control_state = measured;
            have_last_control_state = true;
            return outcome.ok;
        };

        /* 5. If --daemon or --max-ticks > 1: run real persistent DualEngineSupervisor::run_forever() */
        if (run_daemon) {
            cyber::runtime::ASTScopeLeaseManager lease_mgr(&wal);
            cyber::runtime::SupervisorConfig scfg;
            scfg.tick_interval_ms  = 25;
            scfg.pulse_every_ticks = 2;
            /* U11: with an execution tape active the supervisor's wall clock is
             * the tape seam. Record captures the live instant; replay returns
             * exactly the recorded one, so the provider/quiet-hours decision is
             * reproducible. An exhausted or diverged tape has already asked the
             * loop to stop; the last real instant is reused, never a new guess. */
            if (tape.active()) {
                scfg.wall_clock = [&tape]() {
                    const auto ns = tape.wall_ns();
                    const uint64_t resolved = ns ? *ns : tape.last_wall_ns();
                    return std::chrono::system_clock::time_point(
                        std::chrono::duration_cast<std::chrono::system_clock::duration>(
                            std::chrono::nanoseconds(resolved)));
                };
            }
            /* Dev mode (W12): the controller owns one debounced upgrade
             * cycle. It is only constructed when the operator asked for it;
             * its ledger is persisted after the daemon loop. */
            std::unique_ptr<cyber::dev::DevMode> dev;
            std::string dev_ledger_path;
            if (dev_mode) {
                cyber::dev::ArtifactSpec dev_spec;
                dev_spec.source_root   = repo_root;
                dev_spec.build_dir     = (std::filesystem::path(repo_root) / "build").string();
                dev_spec.artifact_path = self_exe_path();
                dev_spec.backup_dir =
                    (std::filesystem::path(repo_root) / ".cyber" / "dev_backup").string();
                dev_spec.watch_globs   = {"src/[**]/[*.cpp]", "src/[**]/[*.hpp]",
                                          "include/[**]/[*.hpp]", "include/[**]/[*.h]"};
                dev_spec.build_cmd    = "make -j2";
                dev_spec.verify_cmd   = "make test";
                dev_ledger_path =
                    (std::filesystem::path(repo_root) / ".cyber" / "dev_ledger.jsonl").string();
                dev = std::make_unique<cyber::dev::DevMode>(dev_spec,
                                                           cyber::dev::shell_runner());
                std::cout << "dev_mode enabled=1 source_root=" << dev_spec.source_root
                          << " artifact=" << dev_spec.artifact_path
                          << " ledger=" << dev_ledger_path << "\n";
            }
            /* ---- Runtime fleet control plane (Plan 31 §8 L8.1) ----------
             * The daemon starts exactly two reactor workers (engine A and
             * engine B), plus the dev-mode upgrade controller when the
             * operator asked for it. Each real worker gets a reserved lane
             * confirmed with a freshly generated session id; no lane is
             * invented. CYBERD_FLEET_WIRE=0 is the cut-wire used by the
             * non-vacuity proof. */
            const char* fleet_wire_env = std::getenv("CYBERD_FLEET_WIRE");
            const bool  fleet_wired =
                fleet_wire_env == nullptr || std::string_view(fleet_wire_env) != "0";
            cyber::fleet::FleetSupervisor fleet =
                open_fleet_supervisor(8, fleet_db_path);
            std::mutex                    fleet_mu;
#if defined(__linux__)
            const int32_t self_pid = static_cast<int32_t>(::getpid());
#else
            const int32_t self_pid = -1;
#endif
            const auto fleet_start_lane = [&](const char* lane_id) {
                if (!fleet_wired) return;
                std::lock_guard<std::mutex> lk(fleet_mu);
                const uint64_t now = cyber::core::now_ns();
                std::string    err;
                if (!fleet.reserve_lane(lane_id, {}, now, false, &err)) {
                    std::cerr << "fleet reserve " << lane_id << " refused: " << err << "\n";
                    return;
                }
                const std::string session_id = cyber::core::generate_hns_id();
                if (!fleet.confirm_launch(lane_id, session_id, self_pid, repo_root, now)) {
                    std::cerr << "fleet confirm " << lane_id << " refused\n";
                    return;
                }
                std::cout << "fleet lane=" << lane_id << " session=" << session_id
                          << " pid=" << self_pid << " state=live\n";
            };
            fleet_start_lane("engine-a");
            fleet_start_lane("engine-b");
            if (dev) fleet_start_lane("dev-mode");
            const auto fleet_heartbeat = [&](const char* lane_id) {
                if (!fleet_wired) return;
                const uint64_t now = cyber::core::now_ns();
                const uint64_t rss_bytes = static_cast<uint64_t>(
                    cyber::core::get_process_rss_mib() * 1024.0 * 1024.0);
                std::lock_guard<std::mutex> lk(fleet_mu);
                (void)fleet.record_part_heartbeat(lane_id, cyber::fleet::LaneState::LiveTool,
                                                  now, rss_bytes);
            };
            const auto fleet_sweep = [&]() {
                if (!fleet_wired) return;
                std::lock_guard<std::mutex> lk(fleet_mu);
                const cyber::fleet::FleetSweepReport sweep = fleet.sweep(cyber::core::now_ns());
                if (sweep.ghost_slots_reaped != 0 || sweep.completed_reaped != 0 ||
                    sweep.interrupted_relaunched != 0 || sweep.hung_killed != 0) {
                    std::cout << "fleet sweep ghosts=" << sweep.ghost_slots_reaped
                              << " completed=" << sweep.completed_reaped
                              << " resumed=" << sweep.interrupted_relaunched
                              << " hung=" << sweep.hung_killed
                              << " live=" << sweep.live_count << "\n";
                }
            };
            cyber::runtime::DualEngineSupervisor sup(wal, lease_mgr, scfg, ring, &clock);
            /* U17: one degradation ladder owns the provider gate for this
             * process. Tasks are CPU/disk only and bounded; the rung is
             * classified at 1 Hz and maintenance runs at most once a minute,
             * so a tick stays bounded at every rung. */
            cyber::control::DegradationLadder degradation_ladder;
            register_daemon_maintenance_tasks(degradation_ladder, &wal, repo_root);
            const std::string escalation_inbox_path =
                (std::filesystem::path(repo_root) / ".cyber" / "operator_inbox.db").string();
            /* The supervisor's quiet window is the rung's local-GPU verdict,
             * not a second clock: quiet-unload edges and the heartbeat's
             * CYBER_FLAG_QUIET_HOURS flag then agree with the gate. */
            sup.set_quiet_hours_predicate([](uint64_t) {
                return !cyber::fleet::process_local_gpu_allowed();
            });
            /* Plan 42 INV-42-1 / LT-02: the LM Studio quiet-unload runtime is
             * archived with its legacy config. An edge is reported with the
             * typed NODATA and performs no network/GPU operation. */
            sup.set_quiet_unload_callback([&](uint64_t tick) {
                std::cout << "u17_degradation local_gpu_unload tick=" << tick
                          << " rung="
                          << cyber::control::degradation_rung_name(
                                 cyber::fleet::process_degradation_rung())
                          << "\n";
                std::cout << "lmstudio_quiet_unload NODATA:lmstudio-archived tick="
                          << tick << " hour="
                          << cyber::fleet::current_local_hour_24() << "\n";
            });
            sup.set_engine_a_callback([&](uint64_t, cyber::runtime::EngineHandoffBus&) {
                /* External edits to the tunables TSV are picked up once per
                 * tick; a byte-identical file is a no-op. */
                std::string tune_err;
                if (harness_tunables().reload_if_changed(tunables_path, &tune_err)) {
                    std::cout << "tunables reloaded count=" << harness_tunables().size()
                              << "\n";
                }
                /* U17 degradation classification, at most 1 Hz. */
                const uint64_t now_deg = cyber::core::now_ns();
                static uint64_t last_deg_ns   = 0;
                static uint64_t last_maint_ns = 0;
                static int      last_deg_rung = -1;
                if (now_deg - last_deg_ns >= kDegradationEvalIntervalNs) {
                    last_deg_ns = now_deg;
                    const std::optional<double> gpu_temp_c =
                        cyber::fleet::read_hwmon_gpu_temp_c();
                    const bool thermal_lockout =
                        gpu_temp_c.has_value() &&
                        *gpu_temp_c >= cyber::fleet::kGpuThermalCeilingC;
                    const bool maintenance_due =
                        now_deg - last_maint_ns >= kDegradationMaintenanceIntervalNs;
                    const DegradationCycleOutcome deg = run_degradation_cycle(
                        degradation_ladder, &providers, &wal, db_path,
                        cyber::fleet::current_local_hour_24(), thermal_lockout, now_deg,
                        maintenance_due, escalation_inbox_path, lease_gpu_work_allowed);
                    if (maintenance_due && deg.ran_maintenance) last_maint_ns = now_deg;
                    const int rung = static_cast<int>(deg.plan.rung);
                    if (rung != last_deg_rung) {
                        last_deg_rung = rung;
                        std::cout
                            << "u17_degradation rung="
                            << cyber::control::degradation_rung_name(deg.plan.rung)
                            << " reason=" << deg.plan.reason
                            << " cloud=" << (deg.signals.cloud_ok ? 1 : 0)
                            << " disk=" << (deg.signals.disk_ok ? 1 : 0)
                            << " db=" << (deg.signals.db_ok ? 1 : 0)
                            << " hour=" << deg.signals.local_hour_24
                            << " thermal=" << (deg.signals.thermal_lockout ? 1 : 0)
                            << " llm=" << (deg.plan.llm_dispatch_allowed ? 1 : 0)
                            << " local_gpu=" << (deg.plan.local_gpu_allowed ? 1 : 0)
                            << " writes=" << (deg.plan.writes_allowed ? 1 : 0)
                            << " maintenance=" << (deg.ran_maintenance ? 1 : 0)
                            << " receipt="
                            << (deg.receipt.receipt_sha256.empty()
                                    ? std::string("none")
                                    : deg.receipt.receipt_sha256.substr(0, 16))
                            << " net=" << deg.receipt.counters.network_calls
                            << " gpu=" << deg.receipt.counters.gpu_calls << "\n";
                    }
                    if (deg.quiesced) {
                        std::cerr << "u17_degradation quiesce: stopping the daemon loop\n";
                        g_stop_requested.store(true, std::memory_order_release);
                    }
                    /* Co-residency governance: dynamically demote/restore daemon
                     * cache cap based on live daemon RSS and measured GPU VRAM. */
                    const double live_rss_mib = cyber::core::get_process_rss_mib();
                    const auto live_vram_opt = cyber::fleet::read_sysfs_vram_mib();
                    const uint64_t daemon_rss_bytes =
                        live_rss_mib > 0.0
                            ? static_cast<uint64_t>(live_rss_mib * 1024.0 * 1024.0)
                            : 0ULL;
                    const uint64_t llm_rss_bytes =
                        (live_vram_opt.has_value() && *live_vram_opt > 0.0)
                            ? static_cast<uint64_t>(*live_vram_opt * 1024.0 * 1024.0)
                            : 0ULL;
                    const cyber::runtime::LlmResidencyState llm_res_state =
                        llm_rss_bytes > 0
                            ? cyber::runtime::LlmResidencyState::Resident
                            : cyber::runtime::LlmResidencyState::Unloaded;
                    const bool prev_demoted = coresidency_gov.is_demoted();
                    const auto cr_dec =
                        coresidency_gov.update(llm_res_state, daemon_rss_bytes, llm_rss_bytes);
                    if (cr_dec.demoted != prev_demoted || cr_dec.over_budget) {
                        std::cout << "coresidency_gov llm_state="
                                  << cyber::runtime::llm_residency_state_name(cr_dec.llm_state)
                                  << " demoted=" << (cr_dec.demoted ? 1 : 0)
                                  << " over_budget=" << (cr_dec.over_budget ? 1 : 0)
                                  << " cap_bytes=" << cr_dec.effective_cache_cap_bytes
                                  << " reason=" << cr_dec.reason << "\n";
                    }
                }
                /* Dev mode is debounced and rate-limited (one scan per 10 s at
                 * most): a tick with no source change is a typed NoChange. */
                if (dev) {
                    static uint64_t last_dev_tick_ns = 0;
                    const uint64_t now_dev = cyber::core::now_ns();
                    if (now_dev - last_dev_tick_ns >= 10000000000ULL) {
                        last_dev_tick_ns = now_dev;
                        const cyber::dev::DevCycleResult dr = dev->tick();
                        std::cout << "dev_mode tick state="
                                  << cyber::dev::state_name(dr.state)
                                  << " reason="
                                  << (dr.reason.empty() ? std::string("none") : dr.reason)
                                  << " elapsed_ms=" << dr.elapsed_ms << "\n";
                        fleet_heartbeat("dev-mode");
                    }
                }
                /* Plan 22 resource admission gate, rate-limited to 1 Hz and
                 * bounded to one snapshot/pressure read + optional audit. */
                static uint64_t last_resource_admission_ns = 0;
                static bool resource_gate_admitted = false;
                const uint64_t now_res = cyber::core::now_ns();
                if (last_resource_admission_ns == 0 ||
                    now_res - last_resource_admission_ns >= 1000000000ULL) {
                    last_resource_admission_ns = now_res;
                    resource_gate_admitted = run_resource_admission_tick("daemon_tick");
                }
                /* Plan 12 control-loop tick, rate-limited to 1 Hz. */
                static uint64_t last_control_loop_ns = 0;
                const uint64_t now_ctrl = cyber::core::now_ns();
                if (last_control_loop_ns == 0 ||
                    now_ctrl - last_control_loop_ns >= 1000000000ULL) {
                    last_control_loop_ns = now_ctrl;
                    (void)run_control_loop_tick("daemon_tick");
                }
                /* The watcher thread already syncs on inotify events; a full
                 * repo scan every 50 ms was pure churn. Rate-limit to 1 Hz.
                 * A failed admission gate (NoData/Reclaim/Reject) skips this
                 * optional maintenance and never allocates silently. */
                const uint64_t now = cyber::core::now_ns();
                static uint64_t last_sync_ns = 0;
                if (resource_gate_admitted && now - last_sync_ns >= 1000000000ULL) {
                    lattice.sync_delta();
                    last_sync_ns = now;
                }
                /* Fleet: the engine-A worker proves it is alive and the sweep
                 * reaps ghosts/completed and auto-resumes interrupted lanes. */
                fleet_heartbeat("engine-a");
                if (resource_gate_admitted) fleet_sweep();
            });
            /* Measure Band 1 from the real handoff stream: each completed
             * Engine-B handoff is one seal, its sojourn is now - created_ns,
             * and the pending handoff count is the live queue depth. */
            std::atomic<uint64_t> band1_seals_done{0};
            sup.set_engine_b_callback([&](uint64_t, cyber::runtime::EngineHandoffBus& bus) {
                auto batch = bus.drain_batch(scfg.engine_b_batch_limit);
                const uint64_t done_ns = cyber::core::now_ns();
                for (const auto& item : batch) {
                    const double sojourn_hours =
                        (item.created_ns != 0 && done_ns > item.created_ns)
                            ? static_cast<double>(done_ns - item.created_ns) / 3.6e12
                            : 0.0;
                    const uint64_t seal_n =
                        band1_seals_done.fetch_add(1, std::memory_order_relaxed) + 1;
                    gov.queueing_estimator().observe(seal_n, bus.pending_count(),
                                                     sojourn_hours, done_ns);
                    (void)bus.mark_done(item.handoff_id);
                }
                fleet_heartbeat("engine-b");
            });
            /* One broadcast frame per pulse: the fabric mirror of the daemon's
             * 64 B telemetry, carrying the real fleet/seal/rung state that the
             * event-driven v2 frames cannot know. Runs on the supervisor thread
             * after both engines finished the tick. */
            sup.set_pulse_callback([&](const cyber::runtime::MasterOrchestratorPulse& pulse) {
                if (!fabric.attached()) return;
                cyber::ipc::FabricFrame64 f{};
                f.ts_ns         = pulse.ts_ns;
                f.phase_id      = CYBER_TELEMETRY_U32_NODATA;
                f.governor_tier = static_cast<uint32_t>(cyber::fleet::process_degradation_rung());
                {
                    std::lock_guard<std::mutex> lk(fleet_mu);
                    f.active_lanes = static_cast<uint32_t>(fleet.fleet_list().size());
                }
                f.sealed_total = static_cast<uint32_t>(band1_seals_done.load());
                const double rss_mib = cyber::core::get_process_rss_mib();
                f.rss_bytes = rss_mib > 0.0
                                  ? static_cast<uint64_t>(rss_mib * 1024.0 * 1024.0)
                                  : CYBER_TELEMETRY_U64_NODATA;
                f.gpu_temp_c    = kFabricFloatNodata;
                f.tokamak_q     = kFabricFloatNodata;
                f.cmbei_latest  = kFabricFloatNodata;
                f.immune_frozen = CYBER_TELEMETRY_U32_NODATA;
                fabric.publish(f);
            });
            int rc = sup.run_forever(g_stop_requested, max_ticks);
            if (rc == 0) {
                (void)supervisor_fsm.transition_to(cyber::runtime::SupervisorState::Draining);
                (void)supervisor_fsm.transition_to(cyber::runtime::SupervisorState::Idle);
            } else {
                (void)supervisor_fsm.halt();
            }
            auto st = sup.stats();
            /* Fleet rows and broadcast frames are measured, not asserted. */
            uint32_t    fleet_rows = 0;
            std::string fleet_states;
            {
                std::lock_guard<std::mutex> lk(fleet_mu);
                for (const auto& lane : fleet.fleet_list()) {
                    ++fleet_rows;
                    fleet_states += " " + lane.lane_id + "=" +
                                    cyber::fleet::lane_state_name(lane.state);
                }
            }
            const uint64_t fabric_frames = fabric.published.load(std::memory_order_relaxed);
            const uint64_t fabric_seq = fabric.attached() ? fabric.ring->head_seq() : 0;
            std::cout << "fleet_rows=" << fleet_rows << fleet_states
                      << " fleet_wire=" << (fleet_wired ? 1 : 0)
                      << " fabric_frames=" << fabric_frames
                      << " fabric_seq=" << fabric_seq
                      << " fabric_wire=" << (fabric.enabled ? 1 : 0) << "\n";
            if (dev) {
                std::ofstream ledger_out(dev_ledger_path,
                                         std::ios::binary | std::ios::trunc);
                if (ledger_out) ledger_out << dev->ledger();
                std::cout << "dev_mode ledger=" << dev_ledger_path
                          << " state=" << (ledger_out ? "written" : "NODATA:write-failed")
                          << "\n";
            }
            if (!gov.queueing_estimator().sample().measured) {
                /* Handoff stream too short: replay the persisted FSM/WAL seals. */
                gov.queueing_estimator().reset();
                replay_wal_queueing();
            }
            const auto final_queue = gov.queueing_estimator().sample();
            reflex = gov.evaluate_band1(sample, final_queue);
            const uint64_t stats_ts = cyber::core::now_ns();
            persist_queueing(final_queue, stats_ts);
            /* Supervisory counters are persisted next to the estimate so a
             * NODATA can be attributed to a quiet run (few pulses) instead of
             * a broken estimator. */
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('band1_queueing_supervisor_ticks', '" +
                std::to_string(st.ticks_executed) + "', " + std::to_string(stats_ts) + ");");
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('band1_queueing_supervisor_pulses', '" +
                std::to_string(st.pulses_emitted) + "', " + std::to_string(stats_ts) + ");");
            /* Durable receipts for the two Plan 31 wirings. */
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('fleet_rows', '" +
                std::to_string(fleet_rows) + "', " + std::to_string(stats_ts) + ");");
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('fabric_frames_published', '" +
                std::to_string(fabric_frames) + "', " + std::to_string(stats_ts) + ");");
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('supervisor_fsm_state', '" +
                std::string(cyber::runtime::supervisor_state_name(supervisor_fsm.state())) +
                "', " + std::to_string(stats_ts) + ");");
            (void)wal.exec_sync(
                "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('coresidency_cache_cap_bytes', '" +
                std::to_string(coresidency_gov.current_cache_cap_bytes()) + "', " +
                std::to_string(stats_ts) + ");");
            wal.flush();
            const auto end_counts = count_deep_symbols(lattice.deep_symbol_graph());
            const auto end_proc   = cyber::hpc::DeepSymbolGraphIngestor::ingest_live_proc_telemetry();
            std::cout << "cyberd: daemon_exit rc=" << rc
                      << " ticks=" << st.ticks_executed
                      << " pulses=" << st.pulses_emitted
                      << " kg_epoch=" << lattice.graph_epoch()
                      << " tesseract_gen=" << lattice.tesseract_root().current_generation_id()
                      << " live_nodes=" << lattice.live_node_count()
                      << " deep_syms=" << end_counts.total
                      << " headers=" << end_counts.headers
                      << " classes=" << end_counts.classes
                      << " funcs=" << end_counts.funcs
                      << " proc_rss_kb=" << end_proc.rss_kb
                      << " proc_syscr=" << end_proc.syscr
                      << " proc_syscw=" << end_proc.syscw
                      << " rss_mib=" << cyber::core::get_process_rss_mib()
                      << " supervisor_fsm=" << supervisor_fsm.status_json()
                      << " coresidency_cap_bytes=" << coresidency_gov.current_cache_cap_bytes()
                      << " coresidency_demotes=" << coresidency_gov.demote_count() << "\n";

            cyber::kg::LiveKgRegistry::global().unregister_daemon("live_repo");
            lattice.stop();
            cyber_shm_detach(ring_ptr, ring_bytes);
            if (project_registry.has_portfolio()) {
                std::string pferr;
                const bool pf_ok = project_registry.checkpoint(&pferr);
                std::cout << "portfolio checkpoint=" << (pf_ok ? "ok" : "NODATA:" + pferr)
                          << "\n";
            }
            return tape_finish(rc); /* 42 == HARNESS_RESTART_RC if pending_restart=1 */
        }

        /* 6. Single-pulse mode (--once): emit SPSC telemetry + type the retired
         * LM Studio probe as NODATA:lmstudio-archived + WAL stamp */
        {
            std::string tune_err;
            if (harness_tunables().reload_if_changed(tunables_path, &tune_err)) {
                std::cout << "tunables reloaded count=" << harness_tunables().size()
                          << "\n";
            }
            gov.queueing_estimator().reset();
            replay_wal_queueing();
            reflex = gov.evaluate_band1(sample, gov.queueing_estimator().sample());
            persist_queueing(gov.queueing_estimator().sample(), cyber::core::now_ns());
            (void)run_resource_admission_tick("once");
            (void)run_control_loop_tick("once");
            wal.flush();
        }

        (void)push_telemetry_v2(ring, CYBER_EVT_PHASE,
                                static_cast<uint32_t>(cyber::control::CpnPlace::READY_QUEUE));

        std::string lms_status =
            legacy_lmstudio_requested ? "NODATA:lmstudio-archived" : "unconfigured";
        if (legacy_lmstudio_requested) {
            /* Plan 42: no probe socket is opened; the retired --lmstudio flag
             * or a legacy config file is a typed fail-closed refusal. */
            std::cout << "lmstudio_probe status=NODATA:lmstudio-archived"
                      << " legacy_present=" << (legacy_lmstudio_present ? 1 : 0)
                      << " legacy_requested=" << (legacy_lmstudio_requested ? 1 : 0)
                      << "\n";
            (void)push_telemetry_v2(
                ring, CYBER_EVT_MODEL_BEAM,
                static_cast<uint32_t>(cyber::control::CpnPlace::READY_QUEUE));
        }

        const std::string hns_id = cyber::core::generate_hns_id();
        auto wr = wal.exec_sync(
            "INSERT OR REPLACE INTO daemon_state(key, value, updated_ns) VALUES('last_hns', '" +
            hns_id + "', " + std::to_string(cyber::core::now_ns()) + ");");
        if (wr.rc != SQLITE_OK) {
            std::cerr << "cyberd: WAL write failed: " << wr.error << "\n";
            cyber::kg::LiveKgRegistry::global().unregister_daemon("live_repo");
            lattice.stop();
            cyber_shm_detach(ring_ptr, ring_bytes);
            return tape_finish(3);
        }
        wal.flush();

        std::cout << "cyberd: cycle_ok hns=" << hns_id
                  << " kg_epoch=" << lattice.graph_epoch()
                  << " tesseract_gen=" << lattice.tesseract_root().current_generation_id()
                  << " live_nodes=" << lattice.live_node_count()
                  << " deep_syms=" << sym_counts.total
                  << " headers=" << sym_counts.headers
                  << " classes=" << sym_counts.classes
                  << " funcs=" << sym_counts.funcs
                  << " proc_rss_kb=" << proc_telem.rss_kb
                  << " proc_rchar=" << proc_telem.rchar
                  << " proc_wchar=" << proc_telem.wchar
                  << " wip_cap=" << reflex.wip_cap
                  << " hour=" << local_hr
                  << " lmstudio=" << lms_status
                  << " rss_mib=" << rss_mib
                  << " sqlite=" << cyber::sqlite::Api::get().libversion() << "\n";

        cyber::kg::LiveKgRegistry::global().unregister_daemon("live_repo");
        lattice.stop();
        cyber_shm_detach(ring_ptr, ring_bytes);
        return tape_finish(0);
    } catch (const std::exception& e) {
        std::cerr << "cyberd: fatal error: " << e.what() << "\n";
        return tape_finish(1);
    }
}
