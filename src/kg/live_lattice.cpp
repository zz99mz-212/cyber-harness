#include "cyber/live_kg.hpp"

#include "cyber/child_env.hpp"
#include "cyber/sandbox.hpp"
#include "cyber/scanner_gate.hpp"

#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/inotify.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#if defined(__linux__)
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#include <algorithm>
#include <bit>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <mutex>
#include <new>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_set>

namespace fs = std::filesystem;

extern char** environ;

// Epoch lifecycle entry points defined in tesseract_root.cpp (header-owned type
// cannot be extended from there, so consumers declare the same signatures).
namespace cyber::tesseract {
enum class JournalStatus : uint8_t {
    Ok = 0,
    RecoveredTornTail,
    CorruptMiddle,
    Divergence,
    NoData
};
struct JournalReplayResult {
    JournalStatus status = JournalStatus::Ok;
    uint64_t      replayed_epochs = 0;
    uint64_t      last_generation_id = 0;
    uint64_t      truncated_bytes = 0;
    uint64_t      total_records = 0;
    uint64_t      valid_records = 0;
    uint64_t      valid_prefix_bytes = 0;
    uint64_t      first_divergent_epoch = 0;
    std::string   expected_sha;
    std::string   actual_sha;
    uint64_t      recovered_generation_id = 0;
    std::string   detail;

    bool ok() const noexcept {
        return status == JournalStatus::Ok ||
               status == JournalStatus::RecoveredTornTail ||
               status == JournalStatus::NoData;
    }
    bool red() const noexcept {
        return status == JournalStatus::CorruptMiddle ||
               status == JournalStatus::Divergence;
    }
};
struct JournalRecoveryOptions {
    bool        quarantine = true;
    bool        apply_valid_prefix = true;
    bool        persist_recovery_snapshot = true;
    std::string quarantine_path;
};
struct JournalRecoveryResult {
    JournalStatus status = JournalStatus::Ok;
    std::string   detail;
    uint64_t      total_records = 0;
    uint64_t      valid_records = 0;
    uint64_t      valid_prefix_bytes = 0;
    uint64_t      first_divergent_epoch = 0;
    std::string   expected_sha;
    std::string   actual_sha;
    std::string   quarantine_path;
    uint64_t      recovered_generation_id = 0;
    uint64_t      journal_bytes = 0;
    double        detect_ms = 0.0;
    bool          quarantined = false;
    bool          recovered = false;
    bool          refused = false;

    bool red() const noexcept {
        return status == JournalStatus::CorruptMiddle ||
               status == JournalStatus::Divergence;
    }
    bool ok() const noexcept {
        return !refused && (status == JournalStatus::Ok ||
                            status == JournalStatus::RecoveredTornTail ||
                            status == JournalStatus::NoData);
    }
};
void        compact_generations(TesseractUniverseRoot& root, size_t max_retained);
bool        journal_append(const std::string& path, const TesseractDelta& delta,
                           uint64_t committed_generation_id, const std::string& committed_sha256);
bool        journal_replay_into(const std::string& path, TesseractUniverseRoot& root, std::string* out_detail);
JournalRecoveryResult journal_recover(const std::string& journal_path,
                                      TesseractUniverseRoot& root,
                                      const JournalRecoveryOptions& options);
std::string journal_recovery_report(const JournalRecoveryResult& r);
struct JournalCheckpointResult {
    bool     ok = false;
    bool     wrote = false;
    uint64_t generation_id = 0;
    uint64_t journal_offset = 0;
    std::string detail;
};
JournalCheckpointResult journal_checkpoint(const std::string& journal_path,
                                           const TesseractUniverseRoot& root,
                                           const std::string& archive_path);
std::string snapshot_content_sha256(const TesseractUniverseRoot& root);
} // namespace cyber::tesseract

namespace cyber::kg {

namespace {

constexpr uint64_t kFnvOffset = 14695981039346656037ULL;
constexpr uint64_t kFnvPrime  = 1099511628211ULL;

uint64_t fnv1a_bytes(std::string_view s, uint64_t seed = kFnvOffset) noexcept {
    uint64_t h = seed;
    for (unsigned char c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= kFnvPrime;
    }
    return h;
}

/* Reads a whole file into one string. `max_bytes` (0 = unlimited) is a hard
 * bound checked against the file size BEFORE allocating: a multi-GiB or sparse
 * file must never be materialized just because its name looks like source.
 * The old ostringstream path grew geometrically and held two copies while
 * reading, which is what let one huge .cpp file reach tens of GiB of virtual
 * address space. */
std::string read_file_bytes(const fs::path& p, bool& ok, size_t max_bytes = 0) {
    ok = false;
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return {};
    ifs.seekg(0, std::ios::end);
    const std::streamoff end = ifs.tellg();
    if (end < 0) return {};
    const uint64_t n = static_cast<uint64_t>(end);
    if (max_bytes != 0 && n > max_bytes) return {};
    ifs.seekg(0, std::ios::beg);
    std::string out(static_cast<size_t>(n), '\0');
    if (n != 0 && !ifs.read(out.data(), static_cast<std::streamsize>(n))) return {};
    ok = true;
    return out;
}

size_t lattice_scan_byte_cap() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_MAX_SCAN_MIB");
    if (raw != nullptr && raw[0] != '\0') {
        char* end = nullptr;
        const unsigned long long mib = std::strtoull(raw, &end, 10);
        if (end != nullptr && *end == '\0' && mib > 0) {
            return static_cast<size_t>(mib) * 1024u * 1024u;
        }
    }
    return 128u * 1024u * 1024u;
}

size_t lattice_file_byte_cap() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_MAX_FILE_MIB");
    if (raw != nullptr && raw[0] != '\0') {
        char* end = nullptr;
        const unsigned long long mib = std::strtoull(raw, &end, 10);
        if (end != nullptr && *end == '\0' && mib > 0) {
            return static_cast<size_t>(mib) * 1024u * 1024u;
        }
    }
    return 8u * 1024u * 1024u;
}

size_t lattice_scan_file_cap() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_MAX_SCAN_FILES");
    if (raw != nullptr && raw[0] != '\0') {
        char* end = nullptr;
        const unsigned long long n = std::strtoull(raw, &end, 10);
        if (end != nullptr && *end == '\0' && n > 0) return static_cast<size_t>(n);
    }
    return 50000u;
}

/* inotify mask for a watched directory: content and structure changes. */
constexpr uint32_t kInotifyWatchMask = IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE |
                                      IN_MOVED_FROM | IN_MOVED_TO | IN_ATTRIB;

/* Directories the incremental watch walk registers per sync_delta. The first
 * sync must not be blocked by the whole recursive walk, so the frontier is
 * drained in bounded batches and resumed by the next sync.
 * CYBER_LATTICE_WATCH_BATCH_DIRS overrides it (positive integer). */
size_t lattice_watch_batch_dirs() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_WATCH_BATCH_DIRS");
    if (raw != nullptr && raw[0] != '\0') {
        char* end = nullptr;
        const unsigned long long n = std::strtoull(raw, &end, 10);
        if (end != nullptr && *end == '\0' && n > 0) return static_cast<size_t>(n);
    }
    return 256u;
}

/* Files per Tesseract commit during the first (in-place) sync. The delta is the
 * largest transient of the sync: one TesseractEntity is ~230 bytes plus its
 * strings and attribute map, and the commit copies the whole delta once more
 * (apply_delta_mutations takes a mutable copy). A bounded batch commits and
 * releases that transient every N files while the final head is identical.
 * 0 restores the old single unbounded delta (the documented cut-wire).
 * CYBER_LATTICE_INGEST_BATCH_FILES overrides it (non-negative integer). */
size_t lattice_ingest_batch_files() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_INGEST_BATCH_FILES");
    if (raw != nullptr && raw[0] != '\0') {
        char* end = nullptr;
        const unsigned long long n = std::strtoull(raw, &end, 10);
        if (end != nullptr && *end == '\0') return static_cast<size_t>(n);
    }
    return 64u;
}

std::string normalize_rel_path(const fs::path& root, const fs::path& abs_p) {
    std::error_code ec;
    fs::path rel = fs::relative(abs_p, root, ec);
    if (ec) return abs_p.generic_string();
    return rel.generic_string();
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

tesseract::EntityKind map_symbol_kind(hpc::SymbolKind k) noexcept {
    switch (k) {
        case hpc::SymbolKind::File:      return tesseract::EntityKind::FILE;
        case hpc::SymbolKind::Header:    return tesseract::EntityKind::HEADER;
        case hpc::SymbolKind::Namespace: return tesseract::EntityKind::NAMESPACE;
        case hpc::SymbolKind::Class:     return tesseract::EntityKind::CLASS;
        case hpc::SymbolKind::Struct:    return tesseract::EntityKind::STRUCT;
        case hpc::SymbolKind::Union:     return tesseract::EntityKind::UNION;
        case hpc::SymbolKind::Enum:      return tesseract::EntityKind::ENUM;
        case hpc::SymbolKind::Field:     return tesseract::EntityKind::FIELD;
        case hpc::SymbolKind::Method:    return tesseract::EntityKind::METHOD;
        case hpc::SymbolKind::Function:  return tesseract::EntityKind::FUNCTION;
        case hpc::SymbolKind::Template:  return tesseract::EntityKind::TEMPLATE;
        case hpc::SymbolKind::Macro:     return tesseract::EntityKind::MACRO;
        case hpc::SymbolKind::TypeAlias: return tesseract::EntityKind::TYPEDEF;
    }
    return tesseract::EntityKind::FUNCTION;
}

tesseract::RelationKind map_edge_kind(hpc::EdgeKind k) noexcept {
    switch (k) {
        case hpc::EdgeKind::Includes:  return tesseract::RelationKind::INCLUDES;
        case hpc::EdgeKind::Inherits:  return tesseract::RelationKind::INHERITS;
        case hpc::EdgeKind::HasField:  return tesseract::RelationKind::HAS_FIELD;
        case hpc::EdgeKind::HasMethod: return tesseract::RelationKind::HAS_METHOD;
        case hpc::EdgeKind::Calls:     return tesseract::RelationKind::CALLS;
        case hpc::EdgeKind::UsesType:  return tesseract::RelationKind::USES_TYPE;
        case hpc::EdgeKind::DefinedIn: return tesseract::RelationKind::DEFINES;
        case hpc::EdgeKind::Contains:  return tesseract::RelationKind::DEFINES;
    }
    return tesseract::RelationKind::CALLS;
}

tesseract::Coord24D make_coord_for_key(std::string_view key, uint8_t kind_tag) noexcept {
    tesseract::Coord24D c{};
    const uint64_t h = fnv1a_bytes(key);
    c.active_dim       = 4;
    c.active_axes_mask = 0xFu;
    c.coords_mask      = static_cast<uint32_t>((h ^ kind_tag) & 0xFu);
    c.axis_values[0]   = static_cast<int16_t>((h & 0x3Fu));
    c.axis_values[1]   = static_cast<int16_t>(((h >> 6) & 0x3Fu));
    c.axis_values[2]   = static_cast<int16_t>(((h >> 12) & 0x3Fu));
    c.axis_values[3]   = static_cast<int16_t>(kind_tag);
    return c;
}

minimax::NodeRole map_to_gan_role(hpc::SymbolKind k) noexcept {
    switch (k) {
        case hpc::SymbolKind::Header:
        case hpc::SymbolKind::File:      return minimax::NodeRole::HEADER;
        case hpc::SymbolKind::Class:     return minimax::NodeRole::CLASS;
        case hpc::SymbolKind::Struct:
        case hpc::SymbolKind::Union:     return minimax::NodeRole::STRUCT;
        case hpc::SymbolKind::Field:     return minimax::NodeRole::FIELD;
        default:                         return minimax::NodeRole::FUNCTION;
    }
}

minimax::EdgeType map_to_gan_edge(hpc::EdgeKind k) noexcept {
    switch (k) {
        case hpc::EdgeKind::Includes:  return minimax::EdgeType::INCLUDES;
        case hpc::EdgeKind::HasField:  return minimax::EdgeType::MEM_LAYOUT;
        case hpc::EdgeKind::Calls:     return minimax::EdgeType::CALLS;
        case hpc::EdgeKind::UsesType:  return minimax::EdgeType::DATA_DEP;
        default:                       return minimax::EdgeType::CONTAINS;
    }
}

minimax::GraphSubgraphSample make_anchored_template_sample(
    const std::string& id, minimax::DefectClass dc, uint64_t seed) {
    auto next_u64 = [&]() -> uint64_t {
        uint64_t z = (seed += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    };
    auto rng_f = [&](float lo, float hi) -> float {
        const double u = static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
        return lo + static_cast<float>(u) * (hi - lo);
    };
    auto benign_feats = [&]() -> std::array<float, minimax::kNodeFeatDim> {
        return {
            rng_f(0.10f, 0.45f), rng_f(0.05f, 0.35f), rng_f(0.00f, 0.18f), rng_f(0.00f, 0.15f),
            rng_f(0.00f, 0.15f), rng_f(0.55f, 0.95f), rng_f(0.05f, 0.30f), rng_f(0.05f, 0.25f),
            rng_f(0.10f, 0.38f), rng_f(0.00f, 0.15f), rng_f(0.35f, 0.80f), rng_f(0.02f, 0.20f)
        };
    };

    minimax::GraphSubgraphSample s;
    s.sample_id     = id;
    s.source_origin = "live_kg_anchor";
    s.label         = dc;

    auto add_node = [&](minimax::NodeRole role, const std::string& name) -> minimax::SubgraphNode& {
        minimax::SubgraphNode nd;
        nd.id              = static_cast<uint32_t>(s.nodes.size());
        nd.role            = role;
        nd.symbol_name     = name;
        nd.features        = benign_feats();
        nd.privilege_level = 1;
        s.nodes.push_back(nd);
        return s.nodes.back();
    };

    switch (dc) {
        case minimax::DefectClass::BENIGN: {
            add_node(minimax::NodeRole::STRUCT, "CleanStruct");
            auto& f = add_node(minimax::NodeRole::FIELD, "aligned_val");
            f.byte_offset = 16;
            f.byte_size   = 8;
            add_node(minimax::NodeRole::FUNCTION, "clean_fn");
            s.edges.push_back({0, 1, minimax::EdgeType::MEM_LAYOUT, 1.0f});
            s.edges.push_back({2, 0, minimax::EdgeType::CALLS, 0.8f});
            break;
        }
        case minimax::DefectClass::CACHE_LINE_STRADDLE: {
            auto& st = add_node(minimax::NodeRole::STRUCT, "HotPacket");
            st.features[minimax::FeatureIndex::kCacheStraddleRisk] = rng_f(0.60f, 0.92f);
            auto& f = add_node(minimax::NodeRole::FIELD, "straddle_field");
            f.byte_offset = 58;
            f.byte_size   = 16;
            f.features[minimax::FeatureIndex::kCacheStraddleRisk] = rng_f(0.70f, 0.96f);
            f.features[minimax::FeatureIndex::kMemBwPressure]     = rng_f(0.55f, 0.90f);
            add_node(minimax::NodeRole::FUNCTION, "packet_update");
            s.edges.push_back({0, 1, minimax::EdgeType::MEM_LAYOUT, 1.0f});
            s.edges.push_back({2, 0, minimax::EdgeType::DATA_DEP, 0.9f});
            break;
        }
        case minimax::DefectClass::HOT_LOOP_ALLOC: {
            add_node(minimax::NodeRole::FUNCTION, "hot_kernel");
            auto& lp = add_node(minimax::NodeRole::LOOP, "inner_loop");
            lp.loop_depth = 2;
            lp.features[minimax::FeatureIndex::kAllocChurn] = rng_f(0.60f, 0.92f);
            auto& al = add_node(minimax::NodeRole::ALLOC, "heap_alloc");
            al.features[minimax::FeatureIndex::kAllocChurn] = rng_f(0.72f, 0.96f);
            s.edges.push_back({0, 1, minimax::EdgeType::CONTAINS, 1.0f});
            s.edges.push_back({1, 2, minimax::EdgeType::CALLS, 1.0f});
            break;
        }
        case minimax::DefectClass::SYSCALL_IN_LOOP: {
            add_node(minimax::NodeRole::FUNCTION, "io_worker");
            auto& lp = add_node(minimax::NodeRole::LOOP, "flush_loop");
            lp.loop_depth = 1;
            lp.features[minimax::FeatureIndex::kIoSyscallDensity] = rng_f(0.60f, 0.92f);
            auto& sc = add_node(minimax::NodeRole::SYSCALL, "write_fd");
            sc.features[minimax::FeatureIndex::kIoSyscallDensity] = rng_f(0.75f, 0.98f);
            s.edges.push_back({0, 1, minimax::EdgeType::CONTAINS, 1.0f});
            s.edges.push_back({1, 2, minimax::EdgeType::CALLS, 1.0f});
            break;
        }
        case minimax::DefectClass::UNVECTORIZABLE_DEP: {
            add_node(minimax::NodeRole::FUNCTION, "scalar_loop_fn");
            auto& lp = add_node(minimax::NodeRole::LOOP, "carried_dep");
            lp.loop_depth = 1;
            lp.features[minimax::FeatureIndex::kVecCoverage]   = rng_f(0.05f, 0.25f);
            lp.features[minimax::FeatureIndex::kBranchEntropy] = rng_f(0.65f, 0.95f);
            auto& fld = add_node(minimax::NodeRole::FIELD, "recurrence");
            fld.features[minimax::FeatureIndex::kVecCoverage]  = rng_f(0.05f, 0.25f);
            s.edges.push_back({0, 1, minimax::EdgeType::CONTAINS, 1.0f});
            s.edges.push_back({1, 2, minimax::EdgeType::DATA_DEP, 1.0f});
            s.edges.push_back({2, 1, minimax::EdgeType::DATA_DEP, 1.0f});
            break;
        }
        case minimax::DefectClass::HEADER_INCLUDE_BLOAT: {
            auto& h0 = add_node(minimax::NodeRole::HEADER, "mega_header.hpp");
            h0.features[minimax::FeatureIndex::kIncludeFanout] = rng_f(0.78f, 0.98f);
            for (int k = 1; k <= 6; ++k) {
                auto& hk = add_node(minimax::NodeRole::HEADER, "dep_" + std::to_string(k) + ".hpp");
                hk.features[minimax::FeatureIndex::kIncludeFanout] = rng_f(0.50f, 0.85f);
                s.edges.push_back({0, static_cast<uint32_t>(k), minimax::EdgeType::INCLUDES, 1.0f});
            }
            break;
        }
        case minimax::DefectClass::AUTHORITY_ESCALATION: {
            auto& u = add_node(minimax::NodeRole::FUNCTION, "untrusted_entry");
            u.privilege_level = 0;
            u.features[minimax::FeatureIndex::kAuthorityDistance] = rng_f(0.02f, 0.18f);
            auto& p = add_node(minimax::NodeRole::FUNCTION, "privileged_commit");
            p.privilege_level = 3;
            p.features[minimax::FeatureIndex::kAuthorityDistance] = rng_f(0.02f, 0.18f);
            s.edges.push_back({0, 1, minimax::EdgeType::PRIVILEGE_FLOW, 1.0f});
            break;
        }
    }
    minimax::refresh_bivector(s);
    return s;
}

bool write_all_fd(int fd, const char* data, size_t len) noexcept {
    size_t written = 0;
    while (written < len) {
        ssize_t n = ::write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        written += static_cast<size_t>(n);
    }
    return true;
}

/* ---------------------------------------------------------------------------
 * Live projection budget.
 *
 * MEASURED on this repository: 8,406 live entities, 260 bytes average,
 * 2,192,581 bytes total. A legacy caller cap of 32 entities therefore dropped
 * 99.6% of the universe. The live view applies a floor budget so the harness
 * can see its whole code base; a caller may raise it but cannot silently
 * lower it below the configured floor. The byte budget is enforced inside
 * TesseractUniverseRoot::project_to_view.
 *
 * Override: CYBER_TESSERACT_LIVE_ENTITY_BUDGET (positive integer).
 * ------------------------------------------------------------------------- */
constexpr size_t kLiveProjectionEntityFloor = 16384;

/* ---------------------------------------------------------------------------
 * Tesseract generation-history ceiling.
 *
 * TesseractUniverseRoot::commit_delta is copy-on-write: every commit clones the
 * full entity map + edge vector into a new GenerationSnapshot and appends it to
 * an internal generation list (the history exists so a caller can pin an old
 * generation for a fresh read). Old snapshots are pure retention - MEASURED at
 * ~6 MiB per commit on this repository. Once the history exceeds this ceiling,
 * compact_generations evicts epochs older than the window in place, preserving
 * the head epoch number and skipping any epoch a reader still pins. This is
 * single-writer safe because every caller holds the daemon's write lock (mu_).
 * ------------------------------------------------------------------------- */
constexpr size_t kMaxRetainedTesseractGenerations = 4;

void compact_tesseract_history(tesseract::TesseractUniverseRoot& root) {
    // Pin-aware retention: compact_generations refuses to evict an epoch a
    // reader still holds, and never leaves a half-built history visible.
    tesseract::compact_generations(root, kMaxRetainedTesseractGenerations);
}

std::string lattice_journal_path(const std::string& repo_root) {
    return (fs::path(repo_root) / ".cyber" / "lattice_journal.log").string();
}

/* Startup memory allowance, shared with the replay guard in tesseract_root.cpp.
 * Default 320 MiB is a replay/startup GROWTH allowance above the pre-replay
 * baseline (see tesseract_root.cpp); the explicit
 * CYBER_LATTICE_REPLAY_MAX_MIB=N override remains an absolute process-RSS
 * hard ceiling so a tiny value deterministically forces refusal. */
size_t lattice_replay_limit_mib() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_REPLAY_MAX_MIB");
    if (raw != nullptr && raw[0] != '\0') {
        char* end = nullptr;
        const unsigned long long mib = std::strtoull(raw, &end, 10);
        if (end != nullptr && *end == '\0' && mib > 0) {
            return static_cast<size_t>(mib);
        }
    }
    return 320;
}

bool lattice_replay_override_is_absolute() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_REPLAY_MAX_MIB");
    if (raw == nullptr || raw[0] == '\0') return false;
    char* end = nullptr;
    const unsigned long long mib = std::strtoull(raw, &end, 10);
    return end != nullptr && *end == '\0' && mib > 0;
}

size_t lattice_process_rss_bytes() noexcept {
    const double mib = cyber::core::get_process_rss_mib();
    if (!(mib > 0.0)) return 0;
    return static_cast<size_t>(mib * 1024.0 * 1024.0);
}

size_t lattice_saturating_add_bytes(size_t a, size_t b) noexcept {
    const size_t max_bytes = static_cast<size_t>(-1);
    return a > max_bytes - b ? max_bytes : a + b;
}

/* In-sync RSS ceiling. Product default is the same 320 MiB allowance as the
 * startup guard, bounded relative to the baseline captured at the start of
 * the sync (a daemon that passed startup must be able to sync). An explicit
 * CYBER_LATTICE_SYNC_MAX_MIB (or legacy CYBER_LATTICE_REPLAY_MAX_MIB override)
 * is an absolute process-RSS cap; 0 is the documented cut-wire that disables
 * the check. */
size_t lattice_sync_limit_mib() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_SYNC_MAX_MIB");
    if (raw != nullptr && raw[0] != '\0') {
        char* end = nullptr;
        const unsigned long long mib = std::strtoull(raw, &end, 10);
        if (end != nullptr && *end == '\0') return static_cast<size_t>(mib);
    }
    return lattice_replay_limit_mib();
}

bool lattice_sync_limit_is_absolute() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_SYNC_MAX_MIB");
    if (raw != nullptr && raw[0] != '\0') {
        char* end = nullptr;
        (void)std::strtoull(raw, &end, 10);
        if (end != nullptr && *end == '\0') return true;
    }
    return lattice_replay_override_is_absolute();
}

/* How often (in files) the in-sync RSS guard samples /proc/self/status. */
constexpr size_t kRssCheckIntervalFiles = 64;

/* Journal growth bound. The journal is append-only; a snapshot at a record
 * boundary plus retirement of the covered bytes keeps startup replay bounded.
 * CYBER_LATTICE_JOURNAL_COMPACT_BYTES overrides the threshold (0 disables).
 * CYBER_LATTICE_JOURNAL_ARCHIVE=1 keeps the retired journal next to it
 * (<journal>.archive); any other non-empty value is used as the archive path. */
constexpr size_t kLatticeJournalCompactBytes = 16u * 1024u * 1024u;

size_t lattice_journal_compact_threshold() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_JOURNAL_COMPACT_BYTES");
    if (raw == nullptr || *raw == '\0') return kLatticeJournalCompactBytes;
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(raw, &end, 10);
    if (end == raw || *end != '\0') return kLatticeJournalCompactBytes;
    return static_cast<size_t>(parsed);
}

std::string lattice_journal_archive_path(const std::string& journal_path) {
    const char* raw = std::getenv("CYBER_LATTICE_JOURNAL_ARCHIVE");
    if (raw == nullptr || *raw == '\0' || std::string_view(raw) == "0") return {};
    if (std::string_view(raw) == "1") return journal_path + ".archive";
    std::string p(raw);
    std::error_code ec;
    if (fs::is_directory(p, ec)) {
        return (fs::path(p) / fs::path(journal_path).filename()).string();
    }
    return p;
}

/* Compacts when the journal exceeds the threshold. Callers hold the daemon's
 * write lock (mu_), which is the single-writer contract the journal and the
 * snapshot retire step rely on. */
void maybe_checkpoint_lattice_journal(const std::string& repo_root,
                                      const tesseract::TesseractUniverseRoot& root) {
    const size_t threshold = lattice_journal_compact_threshold();
    if (threshold == 0) return;
    const std::string journal_path = lattice_journal_path(repo_root);
    std::error_code ec;
    const auto size = fs::file_size(journal_path, ec);
    if (ec || size < threshold) return;
    (void)tesseract::journal_checkpoint(journal_path, root,
                                        lattice_journal_archive_path(journal_path));
}

bool append_lattice_journal(const std::string& repo_root,
                            const tesseract::TesseractUniverseRoot& root,
                            const tesseract::TesseractDelta& delta,
                            const tesseract::CommitResult& commit) {
    if (!commit.ok) {
        return false;
    }
    std::error_code ec;
    fs::create_directories(fs::path(repo_root) / ".cyber", ec);
    const bool appended = tesseract::journal_append(lattice_journal_path(repo_root), delta,
                                                    commit.generation_id,
                                                    tesseract::snapshot_content_sha256(root));
    if (appended) {
        maybe_checkpoint_lattice_journal(repo_root, root);
    }
    return appended;
}

/* One documented memory-budget switch for the live lattice. The product
 * default is on; CYBER_LATTICE_MEMORY_BUDGET=0 is the cut-wire used to show the
 * retention controls are what keep the daemon inside its envelope. */
bool lattice_memory_budget_enabled() noexcept {
    const char* raw = std::getenv("CYBER_LATTICE_MEMORY_BUDGET");
    return raw == nullptr || std::string_view(raw) != "0";
}

/* O(1) bitmask KG write-contract validator backed by ScannerGateKernel. */
ScannerGateKernel& lattice_scanner_gate_kernel() {
    static ScannerGateKernel kernel;
    static std::once_flag init_flag;
    std::call_once(init_flag, []() {
        static constexpr std::string_view kEntityKinds[] = {
            "function", "method", "class", "interface", "enum",
            "type_alias", "module", "variable", "file", "concept"};
        static constexpr std::string_view kRelKinds[] = {
            "calls", "imports", "extends", "implements", "defines",
            "references", "semantic-link"};
        kernel.upsert_contract("live_repo",
                               CompiledContract{to_entity_mask(kEntityKinds),
                                                to_rel_mask(kRelKinds), true});
        static constexpr std::string_view kFindingRelKinds[] = {"references", "semantic-link"};
        kernel.upsert_contract("hpc_audit",
                               CompiledContract{to_entity_mask(kEntityKinds),
                                                to_rel_mask(kFindingRelKinds), true});
    });
    return kernel;
}

} // namespace

ContractCheck validate_lattice_write_contract(std::string_view engine_id,
                                              uint64_t entity_mask,
                                              uint64_t rel_mask,
                                              bool creates_entities) {
    return lattice_scanner_gate_kernel().validate_contract(
        engine_id, entity_mask, rel_mask, creates_entities ? uint8_t{1} : uint8_t{0});
}

namespace {

size_t live_projection_entity_budget(size_t requested) noexcept {
    size_t configured = kLiveProjectionEntityFloor;
    const char* raw = std::getenv("CYBER_TESSERACT_LIVE_ENTITY_BUDGET");
    if (raw != nullptr && *raw != '\0') {
        char* end = nullptr;
        const unsigned long long parsed = std::strtoull(raw, &end, 10);
        if (end != raw && *end == '\0' && parsed > 0) {
            configured = static_cast<size_t>(parsed);
        }
    }
    return std::max(requested, configured);
}

} // namespace

/* ============================================================================
 * 1. SemanticLatticeDaemon (Linux inotify + SHA-256 delta + MetaGNN AVX2)
 * ========================================================================== */

const char* live_delta_status_token(LiveDeltaStatus status) noexcept {
    switch (status) {
        case LiveDeltaStatus::Ok:                 return "ok";
        case LiveDeltaStatus::ScanFileBound:      return "scan-file-bound";
        case LiveDeltaStatus::ScanByteBound:      return "scan-byte-bound";
        case LiveDeltaStatus::ScanFileCountBound: return "scan-file-count-bound";
        case LiveDeltaStatus::ReplayMemoryBound:  return "replay-memory-bound";
        case LiveDeltaStatus::Cancelled:           return "cancelled";
        case LiveDeltaStatus::RefusedMemory:      return "refused-memory";
    }
    return "unknown";
}

SemanticLatticeDaemon::SemanticLatticeDaemon(std::string repo_root,
                                             std::string repo_id,
                                             std::string pcsr_path)
    : repo_root_(std::move(repo_root)),
      repo_id_(std::move(repo_id)),
      pcsr_path_(std::move(pcsr_path)) {}

SemanticLatticeDaemon::~SemanticLatticeDaemon() {
    stop();
}

bool SemanticLatticeDaemon::should_skip_dir(std::string_view dir_name) noexcept {
    /* Harness state and build output are never source: the mutation loop
     * rewrites candidate .cpp files under .cyber continuously, and ingesting
     * them grew the symbol graph without bound. */
    return dir_name == ".git" || dir_name == "build" || dir_name == ".cache" ||
           dir_name == "node_modules" || dir_name == "__pycache__" || dir_name == ".venv" ||
           dir_name == ".cyber" || dir_name == "obj" || dir_name == "bin" ||
           dir_name == "target" || dir_name == "dist" || dir_name == "out" ||
           dir_name == ".vs";
}

bool SemanticLatticeDaemon::is_supported_source_file(std::string_view path) noexcept {
    return detect_language(path) != SourceLanguage::Unknown;
}

bool SemanticLatticeDaemon::is_cpp_family_file(std::string_view path) noexcept {
    auto ends_with = [&](std::string_view suf) noexcept {
        return path.size() >= suf.size() &&
               path.substr(path.size() - suf.size()) == suf;
    };
    return ends_with(".h") || ends_with(".hpp") || ends_with(".hh") || ends_with(".hxx") ||
           ends_with(".c") || ends_with(".cpp") || ends_with(".cc") || ends_with(".cxx");
}

bool SemanticLatticeDaemon::init_inotify_watches_locked() {
    if (inotify_fd_ >= 0) {
        ::close(inotify_fd_);
        inotify_fd_ = -1;
    }
    wd_to_dir_.clear();
    dir_to_wd_.clear();
    watch_walk_queue_.clear();
    watch_walk_pending_ = false;
    watch_add_failures_ = 0;

    inotify_fd_ = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd_ < 0) return false;

    /* The caller decides how much of the tree to watch: lazy start registers
     * only the repository root here and finishes the recursive walk inside
     * the first sync_delta; eager start walks it now. */
    return true;
}

void SemanticLatticeDaemon::add_watch_recursive_locked(const std::string& dir_path, bool recursive) {
    if (inotify_fd_ < 0) return;
    std::error_code ec;
    if (!fs::exists(dir_path, ec) || !fs::is_directory(dir_path, ec)) return;

    auto register_dir = [&](const std::string& d) {
        if (dir_to_wd_.count(d)) return;
        int wd = ::inotify_add_watch(inotify_fd_, d.c_str(), kInotifyWatchMask);
        if (wd >= 0) {
            wd_to_dir_[wd] = d;
            dir_to_wd_[d]  = wd;
        }
    };

    register_dir(dir_path);
    if (!recursive) return;

    fs::recursive_directory_iterator it(dir_path, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        if (it->is_directory(ec)) {
            std::string fname = it->path().filename().string();
            if (should_skip_dir(fname)) {
                it.disable_recursion_pending();
                continue;
            }
            register_dir(it->path().string());
        }
    }
}

/* Registers directories from the incremental frontier, processing at most
 * max_dirs frontier entries per call, and queues each one's unregistered child
 * directories. The frontier is a BFS queue, so a batch never restarts the walk
 * from the root: the next sync resumes exactly where this one stopped.
 * Returns the number of watches registered. */
size_t SemanticLatticeDaemon::add_watch_batch_locked(size_t max_dirs) {
    if (inotify_fd_ < 0 || max_dirs == 0) return 0;
    size_t registered = 0;
    size_t budget     = max_dirs;
    while (budget > 0 && !watch_walk_queue_.empty()) {
        --budget;
        std::string d = std::move(watch_walk_queue_.front());
        watch_walk_queue_.pop_front();
        if (dir_to_wd_.count(d)) continue;  // an inotify event path already watched it

        std::error_code ec;
        if (!fs::exists(d, ec) || !fs::is_directory(d, ec)) continue;
        const int wd = ::inotify_add_watch(inotify_fd_, d.c_str(), kInotifyWatchMask);
        if (wd < 0) {
            /* A refused watch is never silently dropped: it is counted and
             * surfaced as the typed watch-add-failed status. Its children are
             * still explored below so one unreadable dir does not strand a
             * whole subtree. */
            ++watch_add_failures_;
        } else {
            wd_to_dir_[wd] = d;
            dir_to_wd_[d]  = wd;
            ++registered;
        }

        std::error_code cec;
        fs::directory_iterator child(d, fs::directory_options::skip_permission_denied, cec);
        fs::directory_iterator end;
        for (; !cec && child != end; child.increment(cec)) {
            std::error_code dec;
            if (!child->is_directory(dec)) continue;
            const std::string name = child->path().filename().string();
            if (should_skip_dir(name)) continue;
            const std::string p = child->path().string();
            if (dir_to_wd_.count(p)) continue;
            watch_walk_queue_.push_back(p);
        }
    }
    watch_walk_pending_ = !watch_walk_queue_.empty();
    return registered;
}

bool SemanticLatticeDaemon::start() {
    if (running_.load(std::memory_order_acquire)) return true;
    cancel_requested_.store(false, std::memory_order_release);
    /* Pre-replay baseline for the startup growth allowance. Everything below
     * (inotify setup, journal replay, optional initial scan) is measured
     * against this RSS, never against an absolute 192 MiB ceiling that a
     * daemon already exceeds before replay starts. */
    const size_t startup_baseline_bytes = lattice_process_rss_bytes();

    /* The initial whole-repo scan is a choice, not a startup invariant.
     * CYBER_LATTICE_LAZY_START=1 defers it: the graph is indexed by the first
     * bounded sync_delta() a query actually needs (cyber-mcp does exactly
     * that). The default stays eager for callers that consume the full graph
     * immediately (cyberd, `cyber watch`). The journal replay below is already
     * bounded either way. */
    const char* lazy_raw = std::getenv("CYBER_LATTICE_LAZY_START");
    const bool lazy_start = lazy_raw != nullptr && std::string_view(lazy_raw) == "1";

    {
        std::unique_lock<std::shared_mutex> lk(mu_);
        if (!init_inotify_watches_locked()) {
            return false;
        }
        /* Eager callers get the whole tree watched up front; lazy ones watch
         * the root now and finish the recursive registration inside the first
         * sync_delta, which already walks the tree. */
        if (lazy_start) {
            add_watch_recursive_locked(repo_root_, false);
            /* Seed the incremental frontier with the root's immediate
             * subdirectories. The recursive walk is drained by sync_delta in
             * bounded batches, not here. */
            watch_walk_queue_.clear();
            std::error_code sec;
            fs::directory_iterator child(repo_root_,
                                         fs::directory_options::skip_permission_denied, sec);
            fs::directory_iterator cend;
            for (; !sec && child != cend; child.increment(sec)) {
                std::error_code dec;
                if (!child->is_directory(dec)) continue;
                const std::string name = child->path().filename().string();
                if (should_skip_dir(name)) continue;
                watch_walk_queue_.push_back(child->path().string());
            }
            watch_walk_pending_ = !watch_walk_queue_.empty();
        } else {
            add_watch_recursive_locked(repo_root_);
        }
    }

    // Crash recovery: replay the durable delta journal to its last consistent
    // record before the first scan. A typed RED (corrupt middle / divergence)
    // is never served: the journal is archived intact under
    // <journal>.divergent-<UTC>, the lattice is rebuilt from the longest
    // validated prefix/snapshot, and that state is checkpointed so the next
    // start is bounded. The daemon refuses to start only when the archive
    // itself cannot be written. The initial full scan below then reconciles the
    // lattice with the working tree.
    {
        std::error_code ec;
        fs::create_directories(fs::path(repo_root_) / ".cyber", ec);
        tesseract::JournalRecoveryOptions options{};
        const tesseract::JournalRecoveryResult recovery =
            tesseract::journal_recover(lattice_journal_path(repo_root_), tesseract_root_, options);
        /* Honesty floor: a structurally corrupt journal (garbage header /
         * bad CRC with records after it) is never served, even when the
         * validated prefix was quarantined and applied.  The recovery already
         * archived the intact journal under <journal>.divergent-<UTC> and
         * checkpointed the rebuilt state, so the next start is bounded; the
         * caller still gets a typed failure now.  A semantic divergence is
         * different: its records are structurally valid and the recovered
         * prefix/snapshot is a coherent state, so it starts from that (the
         * quarantine is reported below). The refusal is quiet here because the
         * caller owns the typed message (the CLI prints
         * `NODATA:live-kg-start-failed`). */
        if (recovery.status == tesseract::JournalStatus::CorruptMiddle) {
            return false;
        }
        if (recovery.refused) {
            if (recovery.detail.rfind("NODATA:journal-replay-memory-bound", 0) == 0) {
                std::fprintf(stderr,
                             "cyber-lattice: refusing startup: NODATA:live-kg-start-memory-bound: %s\n"
                             "  the journal was left intact (not quarantined);\n"
                             "  raise CYBER_LATTICE_REPLAY_MAX_MIB (absolute cap, now %zu MiB) "
                             "or archive %s\n",
                             recovery.detail.c_str(), lattice_replay_limit_mib(),
                             lattice_journal_path(repo_root_).c_str());
            } else {
                std::fprintf(stderr,
                             "cyber-lattice: refusing startup: %s\n"
                             "  repair: inspect the archived journal (%s.divergent-*);\n"
                             "          the library entry point is cyber::tesseract::journal_recover()\n",
                             recovery.detail.c_str(),
                             lattice_journal_path(repo_root_).c_str());
            }
            return false;
        }
        if (recovery.quarantined) {
            std::fprintf(stderr,
                         "cyber-lattice: recovered divergent journal: %s\n"
                         "  generation=%llu valid-records=%llu first-divergent-epoch=%llu "
                         "expected=%s actual=%s quarantine=%s\n",
                         recovery.detail.c_str(),
                         static_cast<unsigned long long>(recovery.recovered_generation_id),
                         static_cast<unsigned long long>(recovery.valid_records),
                         static_cast<unsigned long long>(recovery.first_divergent_epoch),
                         recovery.expected_sha.empty() ? "NODATA" : recovery.expected_sha.substr(0, 16).c_str(),
                         recovery.actual_sha.empty() ? "NODATA" : recovery.actual_sha.substr(0, 16).c_str(),
                         recovery.quarantine_path.c_str());
        }
        // Bound journal growth: the replay above is complete, so a snapshot at
        // this boundary plus retirement of the covered bytes keeps the next
        // startup's replay proportional to the tail, not the whole history.
        maybe_checkpoint_lattice_journal(repo_root_, tesseract_root_);
    }

    /* The initial whole-repo scan is a choice, not a startup invariant (the
     * lazy switch was resolved at the top of start()). */
    if (!lazy_start) {
        // No reader exists yet, so the Tesseract delta is applied to the
        // replayed head in place (one head resident, not two).
        sync_delta(true);

        /* The initial scan (and any journal replay before it) builds and
         * discards large temporary maps, so the allocator keeps free arenas.
         * The daemon's mem05.gc maintenance task only runs at the maintenance
         * rung, which a healthy daemon never reaches, so hand the arenas back
         * here once. */
#if defined(__GLIBC__)
        (void)::malloc_trim(0);
#endif
    }

    /* Hard startup guard: replay (and, when eager, the initial scan) growth
     * above the pre-start baseline must fit the configured allowance. The
     * default is baseline + 320 MiB; an explicit CYBER_LATTICE_REPLAY_MAX_MIB
     * is the legacy absolute process ceiling used to force refusal in tests.
     * A breach is a typed refusal, never a silently-degraded daemon. */
    {
        const size_t limit_mib = lattice_replay_limit_mib();
        const bool   absolute  = lattice_replay_override_is_absolute();
        const size_t allowance = limit_mib * 1024u * 1024u;
        const size_t ceiling   = absolute
                                     ? allowance
                                     : lattice_saturating_add_bytes(startup_baseline_bytes,
                                                                    allowance);
        const size_t rss       = lattice_process_rss_bytes();
        if (rss > ceiling) {
            const size_t growth = rss > startup_baseline_bytes
                                      ? rss - startup_baseline_bytes
                                      : 0;
            std::fprintf(stderr,
                         "cyber-lattice: refusing startup: "
                         "NODATA:live-kg-start-memory-bound:rss_kib=%zu:baseline_kib=%zu:"
                         "growth_kib=%zu:limit_kib=%zu:allowance_kib=%zu:mode=%s\n",
                         rss / 1024, startup_baseline_bytes / 1024, growth / 1024,
                         ceiling / 1024, allowance / 1024,
                         absolute ? "absolute" : "growth");
            return false;
        }
    }

    running_.store(true, std::memory_order_release);
    watcher_thread_ = std::thread(&SemanticLatticeDaemon::watcher_loop, this);
    return true;
}

void SemanticLatticeDaemon::stop() {
    request_cancel();
    bool expected = true;
    if (running_.compare_exchange_strong(expected, false, std::memory_order_acq_rel)) {
        if (watcher_thread_.joinable()) {
            watcher_thread_.join();
        }
    }
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (inotify_fd_ >= 0) {
        ::close(inotify_fd_);
        inotify_fd_ = -1;
    }
    wd_to_dir_.clear();
    dir_to_wd_.clear();
    watch_walk_pending_ = false;
    watch_walk_queue_.clear();
    watch_add_failures_ = 0;
    if (pcsr_.is_open()) {
        pcsr_.save();
        pcsr_.close();
    }
}

void SemanticLatticeDaemon::drain_inotify_events(bool& saw_events) {
    saw_events = false;
    if (inotify_fd_ < 0) return;

    alignas(struct inotify_event) char buf[8192];
    for (;;) {
        ssize_t len = ::read(inotify_fd_, buf, sizeof(buf));
        if (len <= 0) {
            break;
        }
        saw_events = true;
        ssize_t offset = 0;
        while (offset < len) {
            const auto* ev = reinterpret_cast<const struct inotify_event*>(buf + offset);
            if ((ev->mask & IN_ISDIR) && (ev->mask & (IN_CREATE | IN_MOVED_TO)) && ev->len > 0) {
                std::unique_lock<std::shared_mutex> lk(mu_);
                auto it = wd_to_dir_.find(ev->wd);
                if (it != wd_to_dir_.end()) {
                    std::string sub_name(ev->name);
                    if (!should_skip_dir(sub_name)) {
                        add_watch_recursive_locked((fs::path(it->second) / sub_name).string());
                    }
                }
            }
            offset += static_cast<ssize_t>(sizeof(struct inotify_event) + ev->len);
        }
    }
}

void SemanticLatticeDaemon::watcher_loop() {
    while (running_.load(std::memory_order_acquire)) {
        struct pollfd pfd{};
        pfd.fd     = inotify_fd_;
        pfd.events = POLLIN;
        int rc = ::poll(&pfd, 1, 20);
        if (rc > 0 && (pfd.revents & POLLIN)) {
            bool saw = false;
            drain_inotify_events(saw);
            if (saw) {
                sync_delta();
            }
        }
    }
}

void SemanticLatticeDaemon::build_gnn_inputs(
    const HyperKG& kg,
    const std::unordered_map<uint32_t, double>& risk_scores,
    cognitive::CsrGraphView& out_csr,
    std::vector<std::array<int32_t, cognitive::kLatentDim>>& out_feats) {
    const auto& nodes = kg.nodes();
    const auto& edges = kg.edges();
    const uint32_t n  = static_cast<uint32_t>(nodes.size());

    out_csr.num_nodes = n;
    out_csr.row_offsets.assign(n + 1, 0u);

    for (const auto& e : edges) {
        if (e.src < n && e.dst < n && !nodes[e.src].tombstoned && !nodes[e.dst].tombstoned) {
            ++out_csr.row_offsets[e.src + 1];
        }
    }
    for (uint32_t i = 0; i < n; ++i) {
        out_csr.row_offsets[i + 1] += out_csr.row_offsets[i];
    }

    const uint32_t m = out_csr.row_offsets[n];
    out_csr.col_indices.assign(m, 0u);
    out_csr.edge_family.assign(m, 0u);
    out_csr.edge_dir.assign(m, 0u);
    std::vector<uint32_t> pos = out_csr.row_offsets;

    for (const auto& e : edges) {
        if (e.src < n && e.dst < n && !nodes[e.src].tombstoned && !nodes[e.dst].tombstoned) {
            uint32_t idx = pos[e.src]++;
            out_csr.col_indices[idx] = e.dst;
            out_csr.edge_family[idx] = static_cast<uint8_t>(e.family);
            out_csr.edge_dir[idx]    = 0u;
        }
    }

    out_feats.assign(n, {});
    for (uint32_t i = 0; i < n; ++i) {
        if (nodes[i].tombstoned) continue;
        auto& f = out_feats[i];
        uint32_t deg = out_csr.row_offsets[i + 1] - out_csr.row_offsets[i];
        f[0] = static_cast<int32_t>(std::min<uint32_t>(deg, 64u) * 1024u);
        f[1] = static_cast<int32_t>(nodes[i].mit_layer) * 8192;
        f[2] = static_cast<int32_t>(std::min<uint32_t>(nodes[i].token_cost, 128u) * 512u);
        f[3] = static_cast<int32_t>(static_cast<uint8_t>(nodes[i].lang)) * 8192;
        f[4] = nodes[i].is_extern_c ? cognitive::kOneQ16 : 0;

        auto rit = risk_scores.find(i);
        double r = (rit != risk_scores.end()) ? std::clamp(rit->second, 0.0, 1.0) : 0.0;
        f[5] = static_cast<int32_t>(std::llround(r * static_cast<double>(cognitive::kOneQ16)));
        f[6] = (nodes[i].kind == "sabotage_alert") ? cognitive::kOneQ16 : 0;
        f[7] = (nodes[i].kind == "function") ? cognitive::kOneQ16 : (nodes[i].kind == "file" ? 32768 : 16384);

        uint64_t wh = nodes[i].wl_hash;
        for (uint32_t d = 8; d < cognitive::kLatentDim; ++d) {
            uint8_t byte_val = static_cast<uint8_t>((wh >> ((d - 8u) * 8u)) & 0xFFu);
            f[d] = (static_cast<int32_t>(byte_val) - 128) * 256;
        }
    }
}

void SemanticLatticeDaemon::refresh_pcsr_locked() {
    if (pcsr_path_.empty()) return;
    const uint32_t n = static_cast<uint32_t>(kg_.total_node_count());
    if (n == 0) return;

    const uint32_t edge_cap = std::max<uint32_t>(64u, static_cast<uint32_t>(kg_.edge_count() * 2u + 32u));
    if (pcsr_.is_open()) {
        pcsr_.close();
    }
    if (!pcsr_.create(pcsr_path_, n, edge_cap)) return;

    for (const auto& e : kg_.edges()) {
        if (e.src < n && e.dst < n && !kg_.node(e.src).tombstoned && !kg_.node(e.dst).tombstoned) {
            uint8_t conf_q8 = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(e.weight * 255.0f)), 1, 255));
            pcsr_.insert_edge(e.src, e.dst, e.relation_id == 0 ? 1u : e.relation_id,
                              static_cast<uint8_t>(e.family), conf_q8);
        }
    }
    for (uint32_t i = 0; i < n; ++i) {
        if (kg_.node(i).tombstoned) {
            pcsr_.tombstone_node(i);
        }
    }
    pcsr_.save();
}

size_t SemanticLatticeDaemon::rescore_gnn_locked() {
    kg_.rebuild_csr();
    cognitive::CsrGraphView csr;
    std::vector<std::array<int32_t, cognitive::kLatentDim>> feats;
    build_gnn_inputs(kg_, risk_scores_, csr, feats);
    if (csr.num_nodes == 0) {
        gnn_output_ = {};
        return 0;
    }
    gnn_output_ = gnn_.forward_avx2(csr, feats);
    return kg_.live_node_count();
}

LiveDeltaStats SemanticLatticeDaemon::sync_delta(bool in_place_head) {
    uint64_t t0 = cyber::core::now_ns();
    LiveDeltaStats stats;

    /* Fill in a typed cut and stop.  The epoch is whatever is published; a
     * cut never bumps it, so no partial graph becomes visible. */
    auto mark_cut = [&](LiveDeltaStatus status, std::string detail) {
        stats.status      = status;
        stats.reason      = live_delta_status_token(status);
        stats.detail      = std::move(detail);
        stats.graph_epoch = graph_epoch_.load(std::memory_order_acquire);
        stats.elapsed_us  = static_cast<double>(cyber::core::now_ns() - t0) / 1000.0;
        if (std::getenv("CYBER_LATTICE_TRACE") != nullptr) {
            std::fprintf(stderr, "[lattice-cut] %s %s\n", stats.reason.c_str(),
                         stats.detail.c_str());
        }
    };
    /* One sync owns the pipeline at a time: the watcher thread and an on-demand
     * query must not each run a full-repo scan (measured: two concurrent scans
     * doubled the first-sync peak). The wait holds no lock and is short. */
    {
        bool expected = false;
        while (!sync_active_.compare_exchange_weak(expected, true,
                                                  std::memory_order_acq_rel)) {
            expected = false;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    struct SyncActiveGuard {
        std::atomic<bool>& flag;
        ~SyncActiveGuard() { flag.store(false, std::memory_order_release); }
    } sync_active_guard{sync_active_};
    /* Pre-sync baseline for the default growth allowance. */
    const size_t sync_baseline_bytes = lattice_process_rss_bytes();
    /* A first sync has no published epoch, so no reader can have pinned a
     * generation: applying the delta in place is safe even when the caller did
     * not pass in_place_head (the CLI's first `watch` sync). This keeps one head
     * resident and enables the bounded ingest batching below. If a head really
     * is pinned, apply_delta_in_place refuses with RED:head-pinned before any
     * mutation and the commit falls back to the copy-on-write path. */
    const bool use_in_place = in_place_head ||
                              graph_epoch_.load(std::memory_order_acquire) == 0;
    auto commit_tesseract_delta = [&](tesseract::TesseractDelta& d) {
        if (use_in_place) {
            auto c = tesseract_root_.apply_delta_in_place(d);
            if (c.ok || c.error.find("head-pinned") == std::string::npos) return c;
        }
        return tesseract_root_.commit_delta(d);
    };
    /* One-shot cancel: a request queued by stop()/request_cancel() cuts before
     * any work and is consumed here so the next sync proceeds. */
    if (cancel_requested_.exchange(false, std::memory_order_acq_rel)) {
        mark_cut(LiveDeltaStatus::Cancelled, "cancel-requested-before-scan");
        return stats;
    }

    // Collect current files on disk outside the write lock
    struct DiskFile {
        std::string rel_path;
        uint64_t    mtime_ticks = 0;
        uint64_t    size        = 0;
        bool        unchanged   = false;
        /* Present on disk but deliberately not read this pass (over the
         * per-file or total scan bound). Kept in the map so deletion
         * detection does not tombstone it. */
        bool        skipped     = false;
    };
    std::unordered_map<std::string, DiskFile> disk_files;

    const size_t file_cap   = lattice_file_byte_cap();
    const size_t scan_cap   = lattice_scan_byte_cap();
    const size_t file_count_cap = lattice_scan_file_cap();
    size_t retained_bytes = 0;
    size_t skipped_files  = 0;
    size_t bound_skipped  = 0;
    bool   per_file_cut   = false;
    bool   total_cut      = false;
    size_t seen_files     = 0;

    /* Snapshot the stamp index under a read lock: the scan below runs outside
     * the write lock and must not race the watcher thread's sync_delta. */
    std::unordered_map<std::string, std::pair<uint64_t, uint64_t>> stamps;
    const bool memory_budget = lattice_memory_budget_enabled();
    if (memory_budget) {
        std::shared_lock<std::shared_mutex> peek(mu_);
        stamps = file_stamps_;
    }

    /* In-sync RSS guard: sampled at bounded intervals during the scan and the
     * ingest, never after the fact. A breach is a typed refusal with the
     * measured RSS and the cap, not a silent partial index. Default is
     * baseline + 192 MiB growth; an explicit env value is an absolute cap. */
    const size_t sync_limit_mib = lattice_sync_limit_mib();
    const bool   sync_absolute  = lattice_sync_limit_is_absolute();
    const size_t sync_allowance = sync_limit_mib * 1024u * 1024u;
    const size_t sync_ceiling =
        sync_limit_mib == 0
            ? 0
            : (sync_absolute
                   ? sync_allowance
                   : lattice_saturating_add_bytes(sync_baseline_bytes, sync_allowance));
    auto rss_over = [&]() {
        return sync_limit_mib != 0 && lattice_process_rss_bytes() > sync_ceiling;
    };
    /* Retained allocator arenas are not memory pressure. Reclaim them before
     * refusing, so a big first sync cannot brick every later sync; a genuinely
     * live working set still trips the bound. */
    auto rss_over_now = [&]() {
        if (!rss_over()) return false;
#if defined(__GLIBC__)
        if (memory_budget) (void)::malloc_trim(0);
#endif
        return rss_over();
    };
    auto rss_detail = [&](const char* phase, size_t seen) {
        const size_t rss    = lattice_process_rss_bytes();
        const size_t growth = rss > sync_baseline_bytes ? rss - sync_baseline_bytes : 0;
        char buf[320];
        std::snprintf(buf, sizeof buf,
                      "rss_kib=%zu:baseline_kib=%zu:growth_kib=%zu:limit_kib=%zu:"
                      "allowance_kib=%zu:mode=%s:phase=%s:seen=%zu",
                      rss / 1024, sync_baseline_bytes / 1024, growth / 1024,
                      sync_ceiling / 1024, sync_allowance / 1024,
                      sync_absolute ? "absolute" : "growth", phase, seen);
        return std::string(buf);
    };
    /* CYBER_LATTICE_TRACE=1 prints the measured RSS at each sync phase so the
     * peak can be attributed instead of guessed. Never part of the result. */
    auto trace_phase = [&](const char* phase, size_t seen) {
        if (std::getenv("CYBER_LATTICE_TRACE") == nullptr) return;
        size_t peak_kib = 0;
        {
            std::ifstream st("/proc/self/status");
            std::string line;
            while (std::getline(st, line)) {
                if (line.rfind("VmHWM:", 0) == 0) {
                    peak_kib = std::strtoull(line.c_str() + 6, nullptr, 10);
                    break;
                }
            }
        }
        std::fprintf(stderr, "[lattice-phase] %s seen=%zu rss_kib=%.0f peak_kib=%zu\n",
                     phase, seen, cyber::core::get_process_rss_mib() * 1024.0, peak_kib);
    };

    std::error_code ec;
    if (fs::exists(repo_root_, ec) && fs::is_directory(repo_root_, ec)) {
        if (rss_over_now()) {
            mark_cut(LiveDeltaStatus::RefusedMemory, rss_detail("scan", 0));
            return stats;
        }
        fs::recursive_directory_iterator it(repo_root_, fs::directory_options::skip_permission_denied, ec);
        fs::recursive_directory_iterator end;
        for (; !ec && it != end; it.increment(ec)) {
            if (cancel_requested_.exchange(false, std::memory_order_acq_rel)) {
                mark_cut(LiveDeltaStatus::Cancelled,
                         "cancel-requested-during-scan:seen=" + std::to_string(seen_files));
                return stats;
            }
            if (it->is_directory(ec)) {
                if (should_skip_dir(it->path().filename().string())) {
                    it.disable_recursion_pending();
                }
                continue;
            }
            if (!it->is_regular_file(ec)) continue;
            if (++seen_files > file_count_cap) {
                /* Bounded walk: stop before the metadata map itself becomes the
                 * runaway. Nothing has been ingested yet, so no state changes. */
                std::fprintf(stderr,
                             "cyber-lattice: NODATA:lattice-scan-file-bound:seen=%zu:cap=%zu "
                             "(set CYBER_LATTICE_MAX_SCAN_FILES to raise)\n",
                             seen_files, file_count_cap);
                mark_cut(LiveDeltaStatus::ScanFileCountBound,
                         "seen=" + std::to_string(seen_files) +
                             ":cap=" + std::to_string(file_count_cap));
                return stats;
            }
            if ((seen_files % kRssCheckIntervalFiles) == 0 && rss_over()) {
                mark_cut(LiveDeltaStatus::RefusedMemory, rss_detail("scan", seen_files));
                return stats;
            }
            std::string rel = normalize_rel_path(repo_root_, it->path());
            if (!is_supported_source_file(rel)) continue;
            std::error_code sec;
            const uint64_t size  = static_cast<uint64_t>(it->file_size(sec));
            const uint64_t mtime = static_cast<uint64_t>(
                it->last_write_time(sec).time_since_epoch().count());
            if (sec) continue;
            const auto sit = memory_budget ? stamps.find(rel) : stamps.end();
            if (sit != stamps.end() && sit->second.first == mtime &&
                sit->second.second == size) {
                /* Same stamp as the last verified content: no read, no hash.
                 * file_stamps_ is only written together with file_hashes_,
                 * so a hit also means the path is already indexed. */
                DiskFile df;
                df.rel_path    = rel;
                df.mtime_ticks = mtime;
                df.size        = size;
                df.unchanged   = true;
                disk_files.emplace(rel, std::move(df));
                continue;
            }
            /* Hard per-file and total bounds: a huge/sparse source file (or a
             * workspace full of them) is never materialized. The entry stays
             * in the map so it is not mistaken for a deletion. */
            const bool over_file  = size > file_cap;
            const bool over_total = !over_file && retained_bytes + size > scan_cap;
            if (over_file || over_total) {
                DiskFile df;
                df.rel_path    = rel;
                df.mtime_ticks = mtime;
                df.size        = size;
                df.skipped     = true;
                disk_files.emplace(rel, std::move(df));
                ++skipped_files;
                ++bound_skipped;
                per_file_cut = per_file_cut || over_file;
                total_cut    = total_cut || over_total;
                continue;
            }
            bool ok = false;
            std::string content = read_file_bytes(it->path(), ok, file_cap);
            if (!ok) {
                DiskFile df;
                df.rel_path    = rel;
                df.mtime_ticks = mtime;
                df.size        = size;
                df.skipped     = true;
                disk_files.emplace(rel, std::move(df));
                ++skipped_files;
                continue;
            }
            retained_bytes += content.size();
            DiskFile df;
            df.rel_path    = rel;
            df.mtime_ticks = mtime;
            df.size        = size;
            disk_files.emplace(rel, std::move(df));
            /* `content` dies at the end of this iteration: the scan keeps
             * metadata + hash only, and the ingest re-reads a changed file one
             * at a time. Retaining every file's bytes for the whole sync was
             * the largest measured scan allocation. */
        }
    }
    if (skipped_files > 0) {
        std::fprintf(stderr,
                     "cyber-lattice: NODATA:lattice-scan-byte-bound:skipped=%zu:retained_kib=%zu:"
                     "file-cap-kib=%zu:scan-cap-kib=%zu\n",
                     skipped_files, retained_bytes / 1024, file_cap / 1024, scan_cap / 1024);
    }
    trace_phase("scan", seen_files);
    if (bound_skipped > 0) {
        /* A per-file cap and the total scan cap are distinct cuts; when both
         * fired the per-file one is reported and the detail carries both. */
        stats.status = per_file_cut ? LiveDeltaStatus::ScanFileBound
                                    : LiveDeltaStatus::ScanByteBound;
        stats.reason = live_delta_status_token(stats.status);
        stats.detail = "skipped=" + std::to_string(bound_skipped) +
                       ":retained_kib=" + std::to_string(retained_bytes / 1024) +
                       ":file-cap-kib=" + std::to_string(file_cap / 1024) +
                       ":scan-cap-kib=" + std::to_string(scan_cap / 1024) +
                       ":per-file=" + (per_file_cut ? "1" : "0") +
                       ":total=" + (total_cut ? "1" : "0");
    }

    std::unique_lock<std::shared_mutex> lk(mu_);

    /* Lazy start deferred the recursive inotify registration to here.  This
     * sync already walks the tree, and the watcher thread takes the same lock,
     * so registering under it is race-free.  The walk is drained in bounded
     * batches: one sync registers at most CYBER_LATTICE_WATCH_BATCH_DIRS dirs
     * and the next sync resumes the frontier, so the first sync is not blocked
     * by the whole walk while watching still completes eventually. */
    if (watch_walk_pending_) {
        add_watch_batch_locked(lattice_watch_batch_dirs());
    }
    stats.watch_dirs    = dir_to_wd_.size();
    stats.watch_pending = watch_walk_queue_.size();
    stats.watch_failed  = watch_add_failures_;
    if (inotify_fd_ < 0) {
        stats.watch_status = "watch-no-inotify";
    } else if (watch_walk_pending_) {
        stats.watch_status = "watch-batch-bound";
    } else if (watch_add_failures_ != 0) {
        stats.watch_status = "watch-add-failed";
    } else {
        stats.watch_status = "watch-complete";
    }

    if (rss_over_now()) {
        mark_cut(LiveDeltaStatus::RefusedMemory, rss_detail("ingest", 0));
        return stats;
    }
    trace_phase("watch", 0);

    bool changed = false;
    tesseract::TesseractDelta tdelta;
    tdelta.producer_plane = tesseract::AuthorityPlane::FACT;
    bool has_tesseract_delta = false;

    /* Commit the accumulated Tesseract delta and release its capacity. Only
     * the in-place first sync batches: a copy-on-write commit clones the whole
     * head per call, so batching it would cost more than it saves. The final
     * head is the same as one unbounded delta (the mutation apply is order
     * canonical), and a cut between batches still publishes no graph epoch. */
    const size_t ingest_batch_files = use_in_place ? lattice_ingest_batch_files() : 0;
    size_t batch_files = 0;
    /* Cross-batch duplicates: apply_delta_mutations resolves an entity id (and
     * an edge identity) by canonical last-writer *within one delta*. Batching
     * would let a later batch win regardless of canonical order, so every
     * candidate for an already-committed identity is retained here (a few
     * dozen entities and a few thousand edges on this repo) and re-applied in
     * one final delta: the apply then canonicalizes them exactly as the single
     * unbounded delta did. */
    std::vector<tesseract::TesseractEntity> cross_batch_entities;
    std::vector<tesseract::TesseractEdge>   cross_batch_edges;
    const bool batch_reconcile = use_in_place && ingest_batch_files > 0;
    auto same_edge_identity = [](const tesseract::TesseractEdge& a,
                                 const tesseract::TesseractEdge& b) noexcept {
        return a.src == b.src && a.dst == b.dst && a.kind == b.kind && a.plane == b.plane;
    };
    auto push_entity = [&](tesseract::TesseractEntity&& e) {
        if (batch_reconcile) {
            if (const auto h = tesseract_root_.head()) {
                const auto it = h->entities.find(e.id);
                if (it != h->entities.end()) {
                    cross_batch_entities.push_back(it->second);
                    cross_batch_entities.push_back(e);
                }
            }
        }
        tdelta.upsert_entities.push_back(std::move(e));
    };
    auto push_edge = [&](tesseract::TesseractEdge&& e) {
        if (batch_reconcile) {
            if (const auto h = tesseract_root_.head()) {
                auto it = std::lower_bound(h->edges.begin(), h->edges.end(), e);
                const tesseract::TesseractEdge* found = nullptr;
                if (it != h->edges.end() && same_edge_identity(*it, e)) {
                    found = &*it;
                } else if (it != h->edges.begin() && same_edge_identity(*std::prev(it), e)) {
                    found = &*std::prev(it);
                }
                if (found != nullptr) {
                    cross_batch_edges.push_back(*found);
                    cross_batch_edges.push_back(e);
                }
            }
        }
        tdelta.upsert_edges.push_back(std::move(e));
    };
    auto flush_tesseract_delta = [&]() {
        if (tdelta.upsert_entities.empty() && tdelta.tombstone_entities.empty() &&
            tdelta.upsert_edges.empty() && tdelta.remove_edges.empty()) {
            return;
        }
        tdelta.metrics.dq = static_cast<double>(tdelta.upsert_entities.size()) * 0.005;
        tdelta.metrics.dc = static_cast<double>(tdelta.upsert_edges.size()) * 0.005;
        /* Hand free arenas back before the commit's full-head merkle/snapshot
         * hash allocates its own transients: the peak is live set + that
         * transient, so retained free pages would be counted twice. */
        if (memory_budget) {
#if defined(__GLIBC__)
            (void)::malloc_trim(0);
#endif
        }
        const auto commit = commit_tesseract_delta(tdelta);
        compact_tesseract_history(tesseract_root_);
        append_lattice_journal(repo_root_, tesseract_root_, tdelta, commit);
        trace_phase("tesseract-batch", tdelta.upsert_entities.size());
        has_tesseract_delta = false;
        batch_files = 0;
        /* clear(), not swap: the capacity is bounded by one batch and is
         * reused by the next one, so the allocator does not churn (a
         * free/alloc per batch grew the arena and the RSS peak). */
        tdelta.upsert_entities.clear();
        tdelta.tombstone_entities.clear();
        tdelta.upsert_edges.clear();
        tdelta.remove_edges.clear();
    };

    // 1. Detect added or modified files via SHA-256 content hash
    size_t ingest_seen = 0;
    for (const auto& [rel, df] : disk_files) {
        if (cancel_requested_.exchange(false, std::memory_order_acq_rel)) {
            mark_cut(LiveDeltaStatus::Cancelled,
                     "cancel-requested-during-ingest:files=" + std::to_string(disk_files.size()));
            return stats;
        }
        ++ingest_seen;
        if ((ingest_seen % kRssCheckIntervalFiles) == 0 && rss_over()) {
            mark_cut(LiveDeltaStatus::RefusedMemory, rss_detail("ingest", ingest_seen));
            return stats;
        }
        if (df.unchanged || df.skipped) {
            /* Stamp matched the last verified content, or the file was over a
             * scan bound: keep the existing index entry untouched. */
            continue;
        }
        /* The scan kept no content: re-read exactly this file, bounded by the
         * same per-file cap, and use the fresh bytes for both ingestors. */
        bool read_ok = false;
        std::string content =
            read_file_bytes(fs::path(repo_root_) / rel, read_ok, file_cap);
        if (!read_ok) {
            /* Never record a stamp for bytes we did not index: the next sync
             * retries instead of treating the file as unchanged. */
            continue;
        }
        const std::string content_sha = cyber::core::sha256_hex(content);
        file_stamps_[rel] = {df.mtime_ticks, df.size};
        auto hit = file_hashes_.find(rel);
        bool is_new = (hit == file_hashes_.end());
        if (!is_new && hit->second == content_sha) {
            continue;
        }
        changed = true;
        if (is_new) ++stats.files_added;
        else ++stats.files_modified;

        ParseResult parsed = ingestor_.parse_file(repo_id_, rel, content);

        // Compute set of CIDs that will be live after re-ingestion
        std::unordered_set<std::string> new_cids;
        std::string file_cid = compute_symbol_cid(repo_id_, "file", rel, rel, "file:" + rel);
        new_cids.insert(file_cid);
        for (const auto& s : parsed.symbols) {
            if (!is_toy_fixture_name(s.name) && !is_toy_fixture_name(s.qname)) {
                new_cids.insert(s.cid);
            }
        }

        // Tombstone any previously tracked nodes for this file that no longer exist
        auto prev_it = file_nodes_.find(rel);
        if (prev_it != file_nodes_.end()) {
            for (uint32_t old_id : prev_it->second) {
                if (old_id < kg_.total_node_count() && !kg_.node(old_id).tombstoned) {
                    if (!new_cids.count(kg_.node(old_id).cid)) {
                        if (kg_.tombstone_node(old_id)) {
                            ++stats.nodes_tombstoned;
                        }
                    }
                }
            }
        }

        // Ingest updated AST into HyperKG
        stats.nodes_ingested += kg_.ingest_parse_result(parsed);

        // Record updated node IDs belonging to this file
        std::vector<uint32_t> live_ids;
        if (auto fid = kg_.find_by_cid(file_cid)) {
            live_ids.push_back(*fid);
        }
        for (const auto& s : parsed.symbols) {
            if (auto sid = kg_.find_by_cid(s.cid)) {
                live_ids.push_back(*sid);
            }
        }
        file_nodes_[rel]  = std::move(live_ids);
        file_hashes_[rel] = content_sha;

        // Deep Symbol Graph + Tesseract Universe Root ingestion for live zero-staleness sync
        has_tesseract_delta = true;
        std::vector<tesseract::EntityId> file_tids;
        const bool is_hdr = rel.ends_with(".h") || rel.ends_with(".hpp") ||
                            rel.ends_with(".hh") || rel.ends_with(".hxx");
        auto file_ent = tesseract::TesseractEntity::make(
            is_hdr ? tesseract::EntityKind::HEADER : tesseract::EntityKind::FILE,
            "file:" + rel, rel, tesseract::AuthorityPlane::FACT,
            make_coord_for_key("file:" + rel, is_hdr ? 1 : 0));
        file_ent.location_hint = rel;
        file_ent.attributes["sha256"] = content_sha;
        file_ent.attributes["repo"]   = repo_id_;
        file_tids.push_back(file_ent.id);
        push_entity(std::move(file_ent));

        if (is_cpp_family_file(rel)) {
            const size_t prev_nodes = deep_symbol_graph_.nodes.size();
            const size_t prev_edges = deep_symbol_graph_.edges.size();
            const size_t prev_aps   = deep_symbol_graph_.antipatterns.size();

            deep_ingestor_.ingest_source(deep_symbol_graph_, rel, content);

            for (size_t ni = prev_nodes; ni < deep_symbol_graph_.nodes.size(); ++ni) {
                const auto& dn = deep_symbol_graph_.nodes[ni];
                const auto ek = map_symbol_kind(dn.kind);
                const std::string skey = dn.qname.empty() ? (rel + "::" + dn.name) : dn.qname;
                auto ent = tesseract::TesseractEntity::make(
                    ek, skey, dn.name.empty() ? skey : dn.name,
                    tesseract::AuthorityPlane::FACT,
                    make_coord_for_key(skey, static_cast<uint8_t>(ek)));
                ent.location_hint = dn.file_path + ":" + std::to_string(dn.start_line);
                if (dn.layout.total_size_bytes > 0) {
                    ent.attributes["size_bytes"] = std::to_string(dn.layout.total_size_bytes);
                    ent.attributes["straddles"]  = std::to_string(dn.layout.straddle_field_count);
                }
                if (dn.fn.max_loop_depth > 0) {
                    ent.attributes["loop_depth"] = std::to_string(dn.fn.max_loop_depth);
                }
                file_tids.push_back(ent.id);
                push_entity(std::move(ent));
            }

            for (size_t ei = prev_edges; ei < deep_symbol_graph_.edges.size(); ++ei) {
                const auto& de = deep_symbol_graph_.edges[ei];
                if (de.src < deep_symbol_graph_.nodes.size() &&
                    de.dst < deep_symbol_graph_.nodes.size()) {
                    const auto& sn = deep_symbol_graph_.nodes[de.src];
                    const auto& tn = deep_symbol_graph_.nodes[de.dst];
                    const std::string sk = sn.qname.empty() ? (sn.file_path + "::" + sn.name) : sn.qname;
                    const std::string tk = tn.qname.empty() ? (tn.file_path + "::" + tn.name) : tn.qname;
                    tesseract::TesseractEdge te;
                    te.src             = tesseract::EntityId::from_semantic_key(map_symbol_kind(sn.kind), sk);
                    te.dst             = tesseract::EntityId::from_semantic_key(map_symbol_kind(tn.kind), tk);
                    te.kind            = map_edge_kind(de.kind);
                    te.plane           = tesseract::AuthorityPlane::FACT;
                    te.weight          = static_cast<double>(de.weight);
                    te.evidence_sha256 = content_sha;
                    push_edge(std::move(te));
                }
            }

            for (size_t ai = prev_aps; ai < deep_symbol_graph_.antipatterns.size(); ++ai) {
                const auto& ap = deep_symbol_graph_.antipatterns[ai];
                tesseract::EntityKind aek = tesseract::EntityKind::LOOP_HOTSPOT;
                if (ap.kind == hpc::AntiPatternKind::CacheLineStraddle ||
                    ap.kind == hpc::AntiPatternKind::FalseSharingRisk) {
                    aek = tesseract::EntityKind::CACHE_LINE_STRADDLE;
                } else if (ap.kind == hpc::AntiPatternKind::LoopSyscallIo) {
                    aek = tesseract::EntityKind::SYSCALL_SITE;
                }
                const std::string akey = std::string("ap:") + std::string(hpc::antipattern_kind_name(ap.kind)) +
                                         ":" + ap.file_path + ":" + std::to_string(ap.line);
                auto aent = tesseract::TesseractEntity::make(
                    aek, akey, ap.symbol_qname.empty() ? akey : ap.symbol_qname,
                    tesseract::AuthorityPlane::FACT,
                    make_coord_for_key(akey, static_cast<uint8_t>(aek)));
                aent.location_hint         = ap.file_path + ":" + std::to_string(ap.line);
                aent.attributes["detail"]  = ap.detail;
                file_tids.push_back(aent.id);
                push_entity(std::move(aent));
            }
        }
        /* Replace, never append: a modified file re-emits the same semantic
         * entities, and appending each version grew this map without bound. */
        file_tesseract_ids_[rel] = std::move(file_tids);

        ++batch_files;
        if (ingest_batch_files > 0 && batch_files >= ingest_batch_files) {
            flush_tesseract_delta();
            if (rss_over_now()) {
                mark_cut(LiveDeltaStatus::RefusedMemory, rss_detail("ingest", ingest_seen));
                return stats;
            }
        }
    }

    trace_phase("ingest", ingest_seen);
    if (std::getenv("CYBER_LATTICE_TRACE") != nullptr) {
        std::fprintf(stderr,
                     "[lattice-phase] ingest-hold disk_files=%zu tdelta_ent=%zu "
                     "tdelta_edges=%zu batches_pending=%zu\n",
                     disk_files.size(), tdelta.upsert_entities.size(),
                     tdelta.upsert_edges.size(), batch_files);
    }

    // 2. Detect deleted files and tombstone all their nodes
    std::vector<std::string> deleted_paths;    for (const auto& [rel, _] : file_hashes_) {
        if (!disk_files.count(rel)) {
            deleted_paths.push_back(rel);
        }
    }
    for (const auto& rel : deleted_paths) {
        changed = true;
        ++stats.files_deleted;
        auto nit = file_nodes_.find(rel);
        if (nit != file_nodes_.end()) {
            for (uint32_t nid : nit->second) {
                if (kg_.tombstone_node(nid)) {
                    ++stats.nodes_tombstoned;
                }
            }
            file_nodes_.erase(nit);
        }
        auto tit = file_tesseract_ids_.find(rel);
        if (tit != file_tesseract_ids_.end()) {
            has_tesseract_delta = true;
            for (const auto& tid : tit->second) {
                tdelta.tombstone_entities.push_back(tid);
            }
            file_tesseract_ids_.erase(tit);
        }
        file_hashes_.erase(rel);
        file_stamps_.erase(rel);
    }
    std::set<tesseract::EntityId> tombstoned_ids(tdelta.tombstone_entities.begin(),
                                                 tdelta.tombstone_entities.end());
    /* The scan metadata is no longer needed: deletion detection above was its
     * last reader. Releasing it before the Tesseract commit lowers the peak by
     * the whole metadata map (and its path strings). */
    std::unordered_map<std::string, DiskFile>().swap(disk_files);
    std::unordered_map<std::string, std::pair<uint64_t, uint64_t>>().swap(stamps);
    std::vector<std::string>().swap(deleted_paths);

    // 3. Refresh DeepSymbolGraph include fanout, Tesseract Universe Root, CSR, PCSR, MetaGNN, and bump graph_epoch
    if (changed) {
        deep_symbol_graph_.compute_include_fanout();
    }
    if (has_tesseract_delta || tesseract_root_.current_generation_id() == 0) {
        tdelta.metrics.dq = static_cast<double>(tdelta.upsert_entities.size()) * 0.005;
        tdelta.metrics.dc = static_cast<double>(tdelta.upsert_edges.size()) * 0.005;
        /* Hand free arenas back before the commit's full-head merkle/snapshot
         * hash allocates its own transients: the peak is live set + that
         * transient, so retained free pages would be counted twice. */
        if (memory_budget) {
#if defined(__GLIBC__)
            (void)::malloc_trim(0);
#endif
        }
        const auto commit = commit_tesseract_delta(tdelta);
        compact_tesseract_history(tesseract_root_);
        append_lattice_journal(repo_root_, tesseract_root_, tdelta, commit);
        trace_phase("tesseract-commit", tdelta.upsert_entities.size());
    }
    /* Re-apply every candidate of a cross-batch duplicate in one delta, so the
     * final canonical winner is exactly the one an unbounded delta produced.
     * A tombstone is authority-bearing and wins: never resurrect its id. */
    cross_batch_entities.erase(
        std::remove_if(cross_batch_entities.begin(), cross_batch_entities.end(),
                       [&](const tesseract::TesseractEntity& e) {
                           return tombstoned_ids.contains(e.id);
                       }),
        cross_batch_entities.end());
    if (!cross_batch_entities.empty() || !cross_batch_edges.empty()) {
        tesseract::TesseractDelta fix;
        fix.producer_plane       = tesseract::AuthorityPlane::FACT;
        fix.upsert_entities      = std::move(cross_batch_entities);
        fix.upsert_edges         = std::move(cross_batch_edges);
        fix.metrics.dq           = static_cast<double>(fix.upsert_entities.size()) * 0.005;
        fix.metrics.dc           = static_cast<double>(fix.upsert_edges.size()) * 0.005;
        if (memory_budget) {
#if defined(__GLIBC__)
            (void)::malloc_trim(0);
#endif
        }
        const auto fix_commit    = commit_tesseract_delta(fix);
        compact_tesseract_history(tesseract_root_);
        append_lattice_journal(repo_root_, tesseract_root_, fix, fix_commit);
        trace_phase("tesseract-reconcile", fix.upsert_entities.size());
    }
    if (changed || graph_epoch_.load(std::memory_order_acquire) == 0) {
        refresh_pcsr_locked();
        trace_phase("pcsr", 0);
        stats.gnn_rescored_nodes = rescore_gnn_locked();
        trace_phase("gnn", 0);
        stats.graph_epoch = graph_epoch_.fetch_add(1, std::memory_order_acq_rel) + 1;
    } else {
        stats.graph_epoch = graph_epoch_.load(std::memory_order_acquire);
    }

    stats.elapsed_us = static_cast<double>(cyber::core::now_ns() - t0) / 1000.0;

    /* Optional retained-state trace for memory attribution. Off by default and
     * cheap when disabled; enabled with CYBER_LATTICE_TRACE=1. Every number is
     * a real container size read under the write lock, never a guess. */
    if (std::getenv("CYBER_LATTICE_TRACE") != nullptr) {
        size_t file_tids = 0;
        for (const auto& [_, ids] : file_tesseract_ids_) file_tids += ids.size();
        size_t tess_entities = 0, tess_edges = 0, tess_dead = 0;
        std::string tess_head_sha;
        if (const auto head = tesseract_root_.head()) {
            tess_entities = head->entities.size();
            tess_edges    = head->edges.size();
            tess_head_sha = head->generation_sha256.substr(0, 16);
            for (const auto& [__, ent] : head->entities) {
                if (ent.tombstoned) ++tess_dead;
            }
        }
        std::fprintf(stderr,
                     "[lattice-trace] epoch=%llu kg_nodes=%zu kg_edges=%zu "
                     "dsg_nodes=%zu dsg_edges=%zu dsg_aps=%zu file_tids=%zu "
                     "tess_gens=%zu tess_entities=%zu tess_dead=%zu tess_edges=%zu "
                     "tess_head_sha=%s tess_content_sha=%s rss_kib=%.0f",
                     static_cast<unsigned long long>(stats.graph_epoch),
                     kg_.total_node_count(), kg_.edge_count(),
                     deep_symbol_graph_.nodes.size(), deep_symbol_graph_.edges.size(),
                     deep_symbol_graph_.antipatterns.size(), file_tids,
                     tesseract_root_.generation_count(), tess_entities, tess_dead,
                     tess_edges, tess_head_sha.c_str(),
                     tesseract::snapshot_content_sha256(tesseract_root_).substr(0, 16).c_str(),
                     cyber::core::get_process_rss_mib() * 1024.0);
#if defined(__GLIBC__)
        {
            const struct mallinfo2 mi = ::mallinfo2();
            std::fprintf(stderr, " arena_kib=%zu inuse_kib=%zu free_kib=%zu mmap_kib=%zu",
                         mi.arena / 1024, mi.uordblks / 1024, mi.fordblks / 1024,
                         mi.hblkhd / 1024);
        }
#endif
        std::fprintf(stderr, "\n");
    }
    /* Hand retained arenas back so the next sync starts from the live set and
     * the in-sync ceiling measures the working set, not allocator slack. */
    if (memory_budget) {
#if defined(__GLIBC__)
        (void)::malloc_trim(0);
#endif
    }
    return stats;
}

bool SemanticLatticeDaemon::wait_for_epoch(uint64_t target_epoch, uint32_t timeout_ms) const {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (graph_epoch_.load(std::memory_order_acquire) >= target_epoch) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return graph_epoch_.load(std::memory_order_acquire) >= target_epoch;
}

size_t SemanticLatticeDaemon::watch_count() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return wd_to_dir_.size();
}

size_t SemanticLatticeDaemon::tracked_file_count() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return file_hashes_.size();
}

size_t SemanticLatticeDaemon::live_node_count() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return kg_.live_node_count();
}

size_t SemanticLatticeDaemon::stale_node_count() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    size_t stale = 0;
    for (const auto& n : kg_.nodes()) {
        if (n.tombstoned) continue;
        if (n.kind == "sabotage_alert") continue;
        if (n.path.empty()) continue;
        auto hit = file_hashes_.find(n.path);
        if (hit == file_hashes_.end()) {
            ++stale;
            continue;
        }
        fs::path full = fs::path(repo_root_) / n.path;
        std::error_code ec;
        if (!fs::exists(full, ec)) {
            ++stale;
            continue;
        }
        bool ok = false;
        std::string content = read_file_bytes(full, ok);
        if (!ok || cyber::core::sha256_hex(content) != hit->second) {
            ++stale;
        }
    }
    return stale;
}

BlastRadiusResult SemanticLatticeDaemon::blast_radius_avx2(uint32_t root_id, uint32_t max_hops) const {
    std::unique_lock<std::shared_mutex> lk(mu_);
    return kg_.counterfactual_blast_radius_avx2(root_id, max_hops);
}

std::vector<LiveLodPoint> SemanticLatticeDaemon::project_lod_avx2() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    std::vector<LiveLodPoint> pts;
    const auto& nodes = kg_.nodes();
    pts.reserve(nodes.size());
    for (uint32_t i = 0; i < nodes.size(); ++i) {
        if (nodes[i].tombstoned) continue;
        LiveLodPoint p;
        p.node_id = i;
        if (i < gnn_output_.embeddings.size()) {
            p.x = static_cast<float>(gnn_output_.embeddings[i][0]) / static_cast<float>(cognitive::kOneQ16);
            p.y = static_cast<float>(gnn_output_.embeddings[i][1]) / static_cast<float>(cognitive::kOneQ16);
            p.z = static_cast<float>(gnn_output_.embeddings[i][2]) / static_cast<float>(cognitive::kOneQ16);
        }
        if (i < gnn_output_.heads.size()) {
            p.p_seal_q16 = gnn_output_.heads[i].p_seal_q16;
        }
        auto rit = risk_scores_.find(i);
        p.risk_score = (rit != risk_scores_.end()) ? static_cast<float>(rit->second) : 0.0f;
        pts.push_back(p);
    }
    return pts;
}

cognitive::MetaGnnOutput SemanticLatticeDaemon::latest_gnn_output() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return gnn_output_;
}

std::optional<uint32_t> SemanticLatticeDaemon::find_by_qname(std::string_view qname) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return kg_.find_by_qname(qname);
}

std::optional<uint32_t> SemanticLatticeDaemon::find_by_cid(std::string_view cid) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return kg_.find_by_cid(cid);
}

double SemanticLatticeDaemon::risk_score_for(uint32_t node_id) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    auto it = risk_scores_.find(node_id);
    return (it != risk_scores_.end()) ? it->second : 0.0;
}

void SemanticLatticeDaemon::raise_risk_score(uint32_t node_id, double severity_score) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    double existing = risk_scores_[node_id];
    risk_scores_[node_id] = std::max(existing, std::clamp(severity_score, 0.0, 1.0));
}

hpc::HpcGnnReport SemanticLatticeDaemon::run_live_hpc_audit(const std::string& optional_binary_path) {
    hpc::DeepSymbolGraph graph_copy;
    {
        std::shared_lock<std::shared_mutex> lk(mu_);
        graph_copy = deep_symbol_graph_;
    }

    if (!optional_binary_path.empty()) {
        deep_ingestor_.ingest_elf_and_disasm(optional_binary_path, &graph_copy);
    }
    const auto proc = hpc::DeepSymbolGraphIngestor::ingest_live_proc_telemetry();
    hpc::HpcGnnReport report = hpc_scorer_.score_avx2(graph_copy, &proc);

    std::unique_lock<std::shared_mutex> lk(mu_);
    if (!optional_binary_path.empty() && graph_copy.nodes.size() == deep_symbol_graph_.nodes.size()) {
        for (size_t i = 0; i < graph_copy.nodes.size(); ++i) {
            deep_symbol_graph_.nodes[i].elf_size_bytes        = graph_copy.nodes[i].elf_size_bytes;
            deep_symbol_graph_.nodes[i].avx2_fma_insn_count   = graph_copy.nodes[i].avx2_fma_insn_count;
            deep_symbol_graph_.nodes[i].scalar_insn_count     = graph_copy.nodes[i].scalar_insn_count;
            deep_symbol_graph_.nodes[i].indirect_branch_count = graph_copy.nodes[i].indirect_branch_count;
            deep_symbol_graph_.nodes[i].simd_utilization_ratio = graph_copy.nodes[i].simd_utilization_ratio;
        }
    }
    latest_hpc_report_ = report;

    tesseract::TesseractDelta delta;
    delta.producer_plane = tesseract::AuthorityPlane::FACT;
    size_t committed = 0;
    for (const auto& f : report.findings) {
        if (f.severity < hpc::Severity::High && committed >= 8) continue;
        if (committed >= 64) break;
        const std::string skey = "hpc_finding:" + f.file_path + ":" + f.symbol + ":" +
                                 f.category + ":" + std::to_string(f.line);
        auto ent = tesseract::TesseractEntity::make(
            tesseract::EntityKind::HPC_FINDING,
            skey,
            f.category + "@" + f.symbol,
            tesseract::AuthorityPlane::FACT,
            make_coord_for_key(skey, static_cast<uint8_t>(tesseract::EntityKind::HPC_FINDING)));
        ent.location_hint          = f.file_path + ":" + std::to_string(f.line);
        ent.attributes["severity"] = std::string(hpc::severity_name(f.severity));
        ent.attributes["roi"]      = std::to_string(f.roi);
        ent.attributes["evidence"] = f.evidence;
        delta.upsert_entities.push_back(std::move(ent));
        ++committed;
    }
    if (!delta.upsert_entities.empty()) {
        static constexpr std::string_view kFileEnt[] = {"file"};
        static constexpr std::string_view kRefRel[]  = {"references"};
        const ContractCheck gate = validate_lattice_write_contract(
            "hpc_audit", to_entity_mask(kFileEnt), to_rel_mask(kRefRel), true);
        if (gate.ok) {
            const auto commit = tesseract_root_.commit_delta(delta);
            compact_tesseract_history(tesseract_root_);
            append_lattice_journal(repo_root_, tesseract_root_, delta, commit);
        }
    }
    return report;
}

minimax::MinimaxGanReport SemanticLatticeDaemon::run_live_minimax_gan(uint32_t rounds) {
    hpc::DeepSymbolGraph graph_copy;
    {
        std::shared_lock<std::shared_mutex> lk(mu_);
        graph_copy = deep_symbol_graph_;
    }

    const auto states = hpc::HpcMetaGnnScorer::extract_node_states(graph_copy, nullptr);
    minimax::ExternalDefectOracle oracle;

    // Build adjacency list for fast 1-hop real subgraph extraction
    std::vector<std::vector<size_t>> adj(graph_copy.nodes.size());
    for (size_t ei = 0; ei < graph_copy.edges.size(); ++ei) {
        const auto& e = graph_copy.edges[ei];
        if (e.src < adj.size() && e.dst < adj.size()) {
            adj[e.src].push_back(ei);
        }
    }

    std::vector<minimax::GraphSubgraphSample> live_subgraphs;
    live_subgraphs.reserve(64);

    for (size_t ni = 0; ni < graph_copy.nodes.size() && live_subgraphs.size() < 64; ++ni) {
        const auto& root = graph_copy.nodes[ni];
        if (root.kind != hpc::SymbolKind::Struct && root.kind != hpc::SymbolKind::Class &&
            root.kind != hpc::SymbolKind::Function && root.kind != hpc::SymbolKind::Method &&
            root.kind != hpc::SymbolKind::Header) {
            continue;
        }
        minimax::GraphSubgraphSample sample;
        sample.sample_id     = "live_" + std::to_string(ni) + "_" + (root.name.empty() ? "sym" : root.name);
        sample.source_origin = root.file_path;

        minimax::SubgraphNode rn;
        rn.id              = 0;
        rn.role            = map_to_gan_role(root.kind);
        rn.symbol_name     = root.qname.empty() ? root.name : root.qname;
        rn.features        = (ni < states.size()) ? states[ni].v : std::array<float, minimax::kNodeFeatDim>{};
        rn.privilege_level = 1;
        rn.loop_depth      = root.fn.max_loop_depth;
        sample.nodes.push_back(rn);

        // Attach real struct fields with exact byte offsets/sizes
        for (size_t fi = 0; fi < root.layout.fields.size() && sample.nodes.size() < 12; ++fi) {
            const auto& fl = root.layout.fields[fi];
            minimax::SubgraphNode fn;
            fn.id              = static_cast<uint32_t>(sample.nodes.size());
            fn.role            = minimax::NodeRole::FIELD;
            fn.symbol_name     = fl.name;
            fn.features        = rn.features;
            fn.byte_offset     = fl.byte_offset;
            fn.byte_size       = fl.size_bytes;
            fn.privilege_level = 1;
            if (fl.straddles_cache_line) {
                fn.features[minimax::FeatureIndex::kCacheStraddleRisk] = 0.92f;
            }
            sample.nodes.push_back(fn);
            sample.edges.push_back({0, fn.id, minimax::EdgeType::MEM_LAYOUT, 1.0f});
        }

        // Attach real hot-loop alloc / syscall nodes when present in FunctionMetrics
        if (root.fn.loop_alloc_count > 0 && sample.nodes.size() + 2 <= 12) {
            minimax::SubgraphNode lp;
            lp.id          = static_cast<uint32_t>(sample.nodes.size());
            lp.role        = minimax::NodeRole::LOOP;
            lp.symbol_name = root.name + "_loop";
            lp.features    = rn.features;
            lp.loop_depth  = std::max<uint32_t>(1u, root.fn.max_loop_depth);
            lp.privilege_level = 1;
            sample.nodes.push_back(lp);

            minimax::SubgraphNode al;
            al.id          = static_cast<uint32_t>(sample.nodes.size());
            al.role        = minimax::NodeRole::ALLOC;
            al.symbol_name = "loop_alloc";
            al.features    = rn.features;
            al.features[minimax::FeatureIndex::kAllocChurn] = 0.90f;
            al.privilege_level = 1;
            sample.nodes.push_back(al);

            sample.edges.push_back({0, lp.id, minimax::EdgeType::CONTAINS, 1.0f});
            sample.edges.push_back({lp.id, al.id, minimax::EdgeType::CALLS, 1.0f});
        }
        if (root.fn.loop_io_syscall_count > 0 && sample.nodes.size() + 2 <= 12) {
            minimax::SubgraphNode lp;
            lp.id          = static_cast<uint32_t>(sample.nodes.size());
            lp.role        = minimax::NodeRole::LOOP;
            lp.symbol_name = root.name + "_io_loop";
            lp.features    = rn.features;
            lp.loop_depth  = std::max<uint32_t>(1u, root.fn.max_loop_depth);
            lp.privilege_level = 1;
            sample.nodes.push_back(lp);

            minimax::SubgraphNode sc;
            sc.id          = static_cast<uint32_t>(sample.nodes.size());
            sc.role        = minimax::NodeRole::SYSCALL;
            sc.symbol_name = "loop_syscall";
            sc.features    = rn.features;
            sc.features[minimax::FeatureIndex::kIoSyscallDensity] = 0.92f;
            sc.privilege_level = 1;
            sample.nodes.push_back(sc);

            sample.edges.push_back({0, lp.id, minimax::EdgeType::CONTAINS, 1.0f});
            sample.edges.push_back({lp.id, sc.id, minimax::EdgeType::CALLS, 1.0f});
        }

        // Attach up to 4 real 1-hop neighbors
        for (size_t k = 0; k < adj[ni].size() && sample.nodes.size() < 12; ++k) {
            const auto& de = graph_copy.edges[adj[ni][k]];
            const auto& nb = graph_copy.nodes[de.dst];
            minimax::SubgraphNode nn;
            nn.id              = static_cast<uint32_t>(sample.nodes.size());
            nn.role            = map_to_gan_role(nb.kind);
            nn.symbol_name     = nb.qname.empty() ? nb.name : nb.qname;
            nn.features        = (de.dst < states.size()) ? states[de.dst].v : std::array<float, minimax::kNodeFeatDim>{};
            nn.privilege_level = 1;
            nn.loop_depth      = nb.fn.max_loop_depth;
            sample.nodes.push_back(nn);
            sample.edges.push_back({0, nn.id, map_to_gan_edge(de.kind), de.weight});
        }

        auto verdict = oracle.judge(sample);
        sample.label = verdict.is_defective ? verdict.detected_class : minimax::DefectClass::BENIGN;
        minimax::refresh_bivector(sample);
        live_subgraphs.push_back(std::move(sample));
    }

    // Partition live subgraphs into train + held-out, supplemented with balanced oracle-verified anchors
    std::vector<minimax::GraphSubgraphSample> train_real;
    std::vector<minimax::GraphSubgraphSample> heldout_unseen;
    for (size_t i = 0; i < live_subgraphs.size(); ++i) {
        if (i % 3 == 0) heldout_unseen.push_back(live_subgraphs[i]);
        else train_real.push_back(live_subgraphs[i]);
    }

    const minimax::DefectClass defect_classes[] = {
        minimax::DefectClass::CACHE_LINE_STRADDLE,
        minimax::DefectClass::HOT_LOOP_ALLOC,
        minimax::DefectClass::UNVECTORIZABLE_DEP,
        minimax::DefectClass::SYSCALL_IN_LOOP,
        minimax::DefectClass::HEADER_INCLUDE_BLOAT,
        minimax::DefectClass::AUTHORITY_ESCALATION
    };
    for (uint32_t k = 0; k < 18; ++k) {
        train_real.push_back(make_anchored_template_sample(
            "train_benign_" + std::to_string(k), minimax::DefectClass::BENIGN, 0x1001ULL + k));
        train_real.push_back(make_anchored_template_sample(
            "train_defect_" + std::to_string(k), defect_classes[k % 6], 0x2001ULL + k));
    }
    for (uint32_t k = 0; k < 12; ++k) {
        heldout_unseen.push_back(make_anchored_template_sample(
            "held_benign_" + std::to_string(k), minimax::DefectClass::BENIGN, 0x5001ULL + k));
        heldout_unseen.push_back(make_anchored_template_sample(
            "held_defect_" + std::to_string(k), defect_classes[k % 6], 0x6001ULL + k));
    }

    minimax::MinimaxGanConfig cfg;
    cfg.rounds                    = std::max<uint32_t>(1u, rounds);
    cfg.disc_epochs_per_round     = 4;
    cfg.gen_candidates_per_round  = 48;
    cfg.hardening_epochs_per_round = 3;

    minimax::MinimaxGanReport report = minimax_engine_.run_coevolution(cfg, train_real, heldout_unseen);
    auto live_findings = minimax_engine_.audit_real_subgraphs(live_subgraphs, cfg.finding_confidence_threshold);
    for (auto& lf : live_findings) {
        report.findings.push_back(std::move(lf));
    }

    std::unique_lock<std::shared_mutex> lk(mu_);
    latest_minimax_report_ = report;

    tesseract::TesseractDelta delta;
    delta.producer_plane = tesseract::AuthorityPlane::FACT;

    std::unordered_map<uint8_t, tesseract::EntityId> class_to_antibody;
    for (const auto& ab : report.antibodies) {
        const std::string akey = "antibody:" + ab.antibody_id;
        auto aent = tesseract::TesseractEntity::make(
            tesseract::EntityKind::ANTIBODY,
            akey,
            ab.antibody_id,
            tesseract::AuthorityPlane::FACT,
            make_coord_for_key(akey, static_cast<uint8_t>(tesseract::EntityKind::ANTIBODY)));
        aent.attributes["target_class"]    = minimax::to_string(ab.target_class);
        aent.attributes["mitigation_rule"] = ab.mitigation_rule;
        aent.attributes["support_count"]   = std::to_string(ab.support_count);
        aent.attributes["signature_sha256"] = ab.signature_sha256;
        class_to_antibody[static_cast<uint8_t>(ab.target_class)] = aent.id;
        delta.upsert_entities.push_back(std::move(aent));
    }

    size_t f_count = 0;
    for (const auto& f : report.findings) {
        if (f_count >= 64) break;
        const std::string fkey = "gan_finding:" + f.finding_id + ":" + f.sample_id;
        auto fent = tesseract::TesseractEntity::make(
            tesseract::EntityKind::GAN_FINDING,
            fkey,
            f.kind + "@" + f.sample_id,
            tesseract::AuthorityPlane::FACT,
            make_coord_for_key(fkey, static_cast<uint8_t>(tesseract::EntityKind::GAN_FINDING)));
        fent.attributes["kind"]            = f.kind;
        fent.attributes["defect_class"]    = minimax::to_string(f.defect_class);
        fent.attributes["disc_prob"]       = std::to_string(f.discriminator_prob);
        fent.attributes["oracle_confirmed"] = f.oracle_confirmed ? "true" : "false";
        fent.attributes["summary"]         = f.summary;

        auto ait = class_to_antibody.find(static_cast<uint8_t>(f.defect_class));
        if (ait != class_to_antibody.end()) {
            tesseract::TesseractEdge te;
            te.src             = fent.id;
            te.dst             = ait->second;
            te.kind            = tesseract::RelationKind::MITIGATED_BY_ANTIBODY;
            te.plane           = tesseract::AuthorityPlane::FACT;
            te.weight          = 1.0;
            te.evidence_sha256 = f.structural_fingerprint;
            delta.upsert_edges.push_back(std::move(te));
        }
        delta.upsert_entities.push_back(std::move(fent));
        ++f_count;
    }

    if (!delta.upsert_entities.empty()) {
        const auto commit = tesseract_root_.commit_delta(delta);
        compact_tesseract_history(tesseract_root_);
        append_lattice_journal(repo_root_, tesseract_root_, delta, commit);
    }
    return report;
}

tesseract::ProjectedView SemanticLatticeDaemon::project_live_view(uint32_t target_dim, uint32_t max_entities) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    const uint8_t dim = tesseract::Coord24D::clamp_dim(static_cast<uint8_t>(target_dim));
    return tesseract_root_.project_to_view(
        tesseract::AuthorityPlane::CONTEXT,
        dim,
        std::nullopt,
        live_projection_entity_budget(static_cast<size_t>(max_entities)));
}

/* ============================================================================
 * LiveKgRegistry (Process-wide live KG registry)
 * ========================================================================== */

LiveKgRegistry& LiveKgRegistry::global() {
    static LiveKgRegistry instance;
    return instance;
}

void LiveKgRegistry::register_daemon(std::string repo_id, SemanticLatticeDaemon* daemon, bool make_default) {
    if (!daemon) return;
    std::unique_lock<std::shared_mutex> lk(mu_);
    daemons_[repo_id] = daemon;
    if (make_default || default_repo_id_.empty()) {
        default_repo_id_ = std::move(repo_id);
    }
}

void LiveKgRegistry::unregister_daemon(std::string_view repo_id) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    daemons_.erase(std::string(repo_id));
    if (default_repo_id_ == repo_id) {
        default_repo_id_ = daemons_.empty() ? std::string{} : daemons_.begin()->first;
    }
}

SemanticLatticeDaemon* LiveKgRegistry::get(std::string_view repo_id) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    auto it = daemons_.find(std::string(repo_id));
    if (it == daemons_.end()) return nullptr;
    return it->second;
}

SemanticLatticeDaemon* LiveKgRegistry::default_daemon() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (default_repo_id_.empty()) return nullptr;
    auto it = daemons_.find(default_repo_id_);
    return (it != daemons_.end()) ? it->second : nullptr;
}

std::vector<std::string> LiveKgRegistry::list_repos() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    std::vector<std::string> out;
    out.reserve(daemons_.size());
    for (const auto& [k, _] : daemons_) {
        out.push_back(k);
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::optional<BlastRadiusResult> LiveKgRegistry::blast_radius_live(std::string_view repo_id,
                                                                   uint32_t root_id,
                                                                   uint32_t max_hops) const {
    SemanticLatticeDaemon* d = repo_id.empty() ? default_daemon() : get(repo_id);
    if (!d) return std::nullopt;
    return d->blast_radius_avx2(root_id, max_hops);
}

std::vector<LiveLodPoint> LiveKgRegistry::project_lod_live(std::string_view repo_id) const {
    SemanticLatticeDaemon* d = repo_id.empty() ? default_daemon() : get(repo_id);
    if (!d) return {};
    return d->project_lod_avx2();
}

/* ============================================================================
 * 2. KGDefectVisibilityBus
 * ========================================================================== */

double KGDefectVisibilityBus::severity_for_finding(const fortress::Finding& finding) noexcept {
    double base = 0.0;
    switch (finding.verdict) {
        case fortress::Verdict::BLOCK:         base = 0.95; break;
        case fortress::Verdict::INVESTIGATE:   base = 0.75; break;
        case fortress::Verdict::WARN_AND_FLAG: base = 0.50; break;
        case fortress::Verdict::ACCEPT:        base = 0.0;  break;
    }
    if (finding.root_cause == fortress::RootCause::MODEL_SABOTAGE && base > 0.0) {
        base = std::min(1.0, base + 0.05);
    }
    return base;
}

DefectVisibilityReceipt KGDefectVisibilityBus::publish_finding(
    HyperKG& kg,
    std::unordered_map<uint32_t, double>& risk_scores,
    const fortress::Finding& finding,
    std::string_view target_hint,
    std::string_view file_path) const {
    DefectVisibilityReceipt rc;
    const double sev = severity_for_finding(finding);

    // Resolve target node by CID, then qname, then path/name scan
    std::optional<uint32_t> target_opt = kg.find_by_cid(target_hint);
    if (!target_opt) target_opt = kg.find_by_qname(target_hint);
    if (!target_opt && !file_path.empty()) target_opt = kg.find_by_qname(file_path);
    if (!target_opt) {
        for (const auto& n : kg.nodes()) {
            if (n.tombstoned) continue;
            if ((!target_hint.empty() && (n.name == target_hint || n.path == target_hint)) ||
                (!file_path.empty() && n.path == file_path)) {
                target_opt = n.id;
                break;
            }
        }
    }

    // Create sabotage_alert node for non-ACCEPT findings (or explicit defect vectors)
    std::string alert_qname = "sabotage_alert::" + finding.vector_code + "::" +
                              std::string(target_hint.empty() ? file_path : target_hint);
    std::string alert_usr = "alert:" + finding.vector_code + ":" +
                            cyber::core::sha256_hex(finding.evidence).substr(0, 8);

    KgNode alert;
    alert.kind       = "sabotage_alert";
    alert.name       = "sabotage_alert_" + finding.vector_code;
    alert.qname      = alert_qname;
    alert.path       = std::string(file_path);
    alert.usr        = alert_usr;
    alert.cid        = compute_symbol_cid("fortress", alert.kind, alert.qname, alert.path, alert.usr);
    alert.token_cost = 6;
    alert.mit_layer  = 0;
    alert.extra_tag  = finding.vector_code;

    rc.alert_node_id = kg.add_node(alert);
    rc.alert_cid     = alert.cid;

    if (target_opt.has_value()) {
        uint32_t tid = *target_opt;
        rc.target_node_id = tid;
        rc.previous_risk  = risk_scores[tid];
        // Monotonic max: prevents V37 zero-clamping
        rc.new_risk       = std::max(rc.previous_risk, sev);
        risk_scores[tid]  = rc.new_risk;

        if (rc.alert_node_id != std::numeric_limits<uint32_t>::max()) {
            rc.edge_added = kg.add_edge(rc.alert_node_id, tid, RelationFamily::Causal,
                                        "defect_visibility/blocks_patch", 6,
                                        static_cast<float>(std::max(0.1, sev)));
        }

        if (finding.verdict == fortress::Verdict::BLOCK) {
            kg.record_crash_antibody(kg.node(tid).cid, "sabotage_block",
                                     finding.vector_code + ":" + finding.evidence,
                                     "mitigate_" + finding.vector_code);
        }
    }

    return rc;
}

std::vector<DefectVisibilityReceipt> KGDefectVisibilityBus::publish_scan_report(
    HyperKG& kg,
    std::unordered_map<uint32_t, double>& risk_scores,
    const fortress::ScanReport& report,
    std::string_view target_hint,
    std::string_view file_path) const {
    std::vector<DefectVisibilityReceipt> receipts;
    receipts.reserve(report.findings.size());
    for (const auto& f : report.findings) {
        receipts.push_back(publish_finding(kg, risk_scores, f, target_hint, file_path));
    }
    return receipts;
}

DefectVisibilityReceipt KGDefectVisibilityBus::publish_finding(
    SemanticLatticeDaemon& daemon,
    const fortress::Finding& finding,
    std::string_view target_hint,
    std::string_view file_path) const {
    return daemon.with_write_lock([&](HyperKG& kg,
                                      cognitive::MetaGnnOutput&,
                                      std::unordered_map<uint32_t, double>& risk_scores) {
        return publish_finding(kg, risk_scores, finding, target_hint, file_path);
    });
}

/* ============================================================================
 * 3. RelationshipSynthesizer (SimHash64 + 16-band LSH + Q16 Cosine Affinity)
 * ========================================================================== */

uint64_t RelationshipSynthesizer::compute_simhash64(const KgNode& node) noexcept {
    int32_t acc[64] = {};

    auto add_feature = [&](std::string_view feat, int32_t weight) {
        if (feat.empty()) return;
        uint64_t h = fnv1a_bytes(feat);
        for (uint32_t b = 0; b < 64; ++b) {
            if ((h >> b) & 1ULL) acc[b] += weight;
            else acc[b] -= weight;
        }
    };

    auto tokenize_shingles = [&](std::string_view text, int32_t weight) {
        size_t i = 0;
        while (i < text.size()) {
            while (i < text.size() && !std::isalnum(static_cast<unsigned char>(text[i]))) ++i;
            size_t start = i;
            while (i < text.size() && std::isalnum(static_cast<unsigned char>(text[i]))) ++i;
            if (i > start) {
                add_feature(text.substr(start, i - start), weight);
            }
        }
    };

    add_feature(node.kind, 3);
    tokenize_shingles(node.qname, 2);
    tokenize_shingles(node.name, 2);
    tokenize_shingles(node.path, 1);
    tokenize_shingles(node.extra_tag, 1);

    // Mix WL subtree hash directly into bit accumulator
    uint64_t wl = node.wl_hash;
    for (uint32_t b = 0; b < 64; ++b) {
        if ((wl >> b) & 1ULL) acc[b] += 2;
        else acc[b] -= 2;
    }

    uint64_t fp = 0;
    for (uint32_t b = 0; b < 64; ++b) {
        if (acc[b] >= 0) fp |= (1ULL << b);
    }
    return fp;
}

int32_t RelationshipSynthesizer::cosine_affinity_q16(
    const std::array<int32_t, cognitive::kLatentDim>& a,
    const std::array<int32_t, cognitive::kLatentDim>& b) noexcept {
    double dot = 0.0;
    double na  = 0.0;
    double nb  = 0.0;
    for (uint32_t d = 0; d < cognitive::kLatentDim; ++d) {
        double da = static_cast<double>(a[d]);
        double db = static_cast<double>(b[d]);
        dot += da * db;
        na  += da * da;
        nb  += db * db;
    }
    if (na <= 0.0 || nb <= 0.0) return 0;
    double cos_val = dot / (std::sqrt(na) * std::sqrt(nb));
    cos_val = std::clamp(cos_val, -1.0, 1.0);
    return static_cast<int32_t>(std::llround(cos_val * static_cast<double>(cognitive::kOneQ16)));
}

SynthesisReport RelationshipSynthesizer::synthesize(
    HyperKG& kg,
    const std::vector<std::array<int32_t, cognitive::kLatentDim>>& embeddings,
    int32_t affinity_floor_q16) const {
    SynthesisReport report;
    const auto& nodes = kg.nodes();
    const uint32_t n  = static_cast<uint32_t>(nodes.size());

    std::vector<uint64_t> hashes(n, 0);
    // 16 bands x 16 buckets (4-bit band keys)
    std::array<std::array<std::vector<uint32_t>, 16>, kNumLshBands> buckets{};

    for (uint32_t i = 0; i < n; ++i) {
        if (nodes[i].tombstoned || i >= embeddings.size()) continue;
        uint64_t sh = compute_simhash64(nodes[i]);
        hashes[i] = sh;
        ++report.nodes_indexed;
        for (uint32_t band = 0; band < kNumLshBands; ++band) {
            uint32_t key = static_cast<uint32_t>((sh >> (band * 4u)) & 0xFu);
            buckets[band][key].push_back(i);
        }
    }

    // Generate deduplicated LSH candidate pairs
    std::unordered_set<uint64_t> seen_pairs;
    for (uint32_t band = 0; band < kNumLshBands; ++band) {
        for (uint32_t key = 0; key < 16; ++key) {
            const auto& bucket = buckets[band][key];
            for (size_t a = 0; a < bucket.size(); ++a) {
                for (size_t b = a + 1; b < bucket.size(); ++b) {
                    uint32_t u = bucket[a];
                    uint32_t v = bucket[b];
                    if (u > v) std::swap(u, v);
                    uint64_t pk = (static_cast<uint64_t>(u) << 32) | static_cast<uint64_t>(v);
                    if (!seen_pairs.insert(pk).second) continue;

                    ++report.lsh_candidates_found;
                    int32_t cos_q16 = cosine_affinity_q16(embeddings[u], embeddings[v]);
                    if (cos_q16 >= affinity_floor_q16) {
                        uint32_t hamming = static_cast<uint32_t>(std::popcount(hashes[u] ^ hashes[v]));
                        float w = static_cast<float>(cos_q16) / static_cast<float>(cognitive::kOneQ16);
                        if (kg.add_edge(u, v, RelationFamily::Epistemic, "gnn_proposed_edge", 16, w)) {
                            ++report.edges_emitted;
                            report.proposed_edges.push_back(ProposedEdge{u, v, hamming, cos_q16});
                        }
                    }
                }
            }
        }
    }

    return report;
}

/* ============================================================================
 * 4. LspSessionPool (Stdio JSON-RPC 2.0 Content-Length Framed Client)
 * ========================================================================== */

namespace {

/* Plan 30 §8.8 L7.4 / S12: the LspSessionPool is a bounded, RSS-capped pool.
 *
 *  - Every child is spawned with a hard RLIMIT_AS (default 1 GiB), so a
 *    runaway language server can never reserve the host's address space.  A
 *    child that cannot take the cap exits 126 and the caller gets the typed
 *    `NODATA:lsp-child-rss-cap`.
 *  - When the kernel supports it, the child is confined with a Landlock
 *    ruleset (read-only repo + system trees, read-write scratch) that blocks
 *    TCP bind/connect, plus a seccomp filter that refuses AF_INET/AF_INET6
 *    socket() outright: zero network sockets.  Unsupported kernels degrade
 *    to the rlimit only - the code never claims a sandbox it did not apply.
 *  - Sessions are evicted least-recently-used once CYBER_LSP_POOL_CAPACITY
 *    (default 6) is reached; a request for an evicted language returns the
 *    typed `NODATA:lsp-evicted` instead of silently respawning or crashing.
 *
 * The recency bookkeeping lives here rather than in LspProcess because the
 * public header is ABI-frozen; every access holds both the pool mutex and
 * the registry mutex, in that order.
 */
constexpr uint64_t kLspChildRssCapBytes   = 1024ull * 1024ull * 1024ull; /* 1 GiB */
constexpr size_t   kLspSessionPoolCapacity = 6;

uint64_t lsp_env_u64(const char* name, uint64_t fallback) {
    const char* v = std::getenv(name);
    if (v == nullptr || *v == '\0') return fallback;
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(v, &end, 10);
    return (end != nullptr && *end == '\0') ? static_cast<uint64_t>(parsed) : fallback;
}

/* VmRSS of a child in KiB, or 0 when the process is gone/unreadable.  The
 * sample is both the measurement and the kill trigger for the polled cap. */
uint64_t process_vm_rss_kib(int pid) {
    if (pid <= 0) return 0;
    std::ifstream in("/proc/" + std::to_string(pid) + "/status");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            return std::strtoull(line.c_str() + 6, nullptr, 10);
        }
    }
    return 0;
}

struct SessionLru {
    std::mutex mu;
    std::unordered_map<const void*, std::unordered_map<uint8_t, uint64_t>> last_used;
    std::unordered_map<const void*, std::unordered_set<uint8_t>>           evicted;
    uint64_t tick = 0;
};

SessionLru& session_lru() {
    static SessionLru lru;
    return lru;
}

void lru_touch(const void* owner, uint8_t key) {
    SessionLru& lru = session_lru();
    std::lock_guard<std::mutex> lk(lru.mu);
    lru.last_used[owner][key] = ++lru.tick;
    if (auto e = lru.evicted.find(owner); e != lru.evicted.end()) e->second.erase(key);
}

/* Remember that `key` was dropped by the LRU bound (or the RSS cap) so a later
 * request can answer with a typed reason instead of a silent respawn. */
void lru_mark_evicted(const void* owner, uint8_t key) {
    SessionLru& lru = session_lru();
    std::lock_guard<std::mutex> lk(lru.mu);
    lru.last_used[owner].erase(key);
    lru.evicted[owner].insert(key);
}

void lru_forget(const void* owner) {
    SessionLru& lru = session_lru();
    std::lock_guard<std::mutex> lk(lru.mu);
    lru.last_used.erase(owner);
    lru.evicted.erase(owner);
}

bool lru_was_evicted(const void* owner, uint8_t key) {
    SessionLru& lru = session_lru();
    std::lock_guard<std::mutex> lk(lru.mu);
    const auto it = lru.evicted.find(owner);
    return it != lru.evicted.end() && it->second.count(key) != 0;
}

/* seccomp: EPERM for socket(AF_INET|AF_INET6); AF_UNIX and everything else
 * pass.  Same program as the LspClient child filter. */
#if defined(__linux__)
const sock_filter kDenyInetSocket[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 6),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 4),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 1, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};

int install_inet_socket_filter() noexcept {
    sock_fprog prog{};
    prog.len    = static_cast<unsigned short>(sizeof(kDenyInetSocket) / sizeof(kDenyInetSocket[0]));
    prog.filter = const_cast<sock_filter*>(kDenyInetSocket);
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -errno;
    if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -errno;
    return 0;
}
#else
int install_inet_socket_filter() noexcept { return 0; }
#endif

/* file:// URI -> local path (empty when it is not a file URI). */
std::string uri_path_for_sandbox(std::string_view uri) {
    constexpr std::string_view kPrefix = "file://";
    if (uri.rfind(kPrefix, 0) != 0) return {};
    return std::string(uri.substr(kPrefix.size()));
}

void add_existing_ro(std::vector<std::string>& paths, const std::string& p) {
    if (p.empty()) return;
    std::error_code ec;
    if (!fs::exists(p, ec)) return;
    for (const auto& e : paths) {
        if (e == p) return;
    }
    paths.push_back(p);
}

} // namespace

LspSessionPool::~LspSessionPool() {
    shutdown_all();
    lru_forget(this);
}

void LspSessionPool::set_binary_override(SourceLanguage lang, std::string command, std::vector<std::string> args) {
    std::lock_guard<std::mutex> lk(mu_);
    overrides_[static_cast<uint8_t>(lang)] = BinaryOverride{std::move(command), std::move(args)};
}

std::string LspSessionPool::encode_frame(std::string_view json_body) {
    std::string framed;
    framed.reserve(json_body.size() + 48);
    framed += "Content-Length: ";
    framed += std::to_string(json_body.size());
    framed += "\r\n\r\n";
    framed.append(json_body);
    return framed;
}

bool LspSessionPool::decode_frame(std::string& io_buffer, std::string& out_json_body) {
    size_t hdr_end = io_buffer.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return false;

    std::string_view headers(io_buffer.data(), hdr_end);
    size_t content_length = 0;
    bool found_len = false;

    size_t pos = 0;
    while (pos < headers.size()) {
        size_t eol = headers.find("\r\n", pos);
        if (eol == std::string_view::npos) eol = headers.size();
        std::string_view line = headers.substr(pos, eol - pos);
        pos = (eol < headers.size()) ? (eol + 2) : headers.size();

        // Case-insensitive prefix check for "content-length:"
        constexpr std::string_view kKey = "content-length:";
        if (line.size() >= kKey.size()) {
            bool match = true;
            for (size_t i = 0; i < kKey.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(line[i])) != kKey[i]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                size_t vpos = kKey.size();
                while (vpos < line.size() && (line[vpos] == ' ' || line[vpos] == '\t')) ++vpos;
                size_t val = 0;
                bool any_digit = false;
                while (vpos < line.size() && std::isdigit(static_cast<unsigned char>(line[vpos]))) {
                    val = val * 10u + static_cast<size_t>(line[vpos] - '0');
                    any_digit = true;
                    ++vpos;
                }
                if (any_digit) {
                    content_length = val;
                    found_len = true;
                }
            }
        }
    }

    if (!found_len) return false;
    size_t body_start = hdr_end + 4;
    if (io_buffer.size() < body_start + content_length) return false;

    out_json_body.assign(io_buffer, body_start, content_length);
    io_buffer.erase(0, body_start + content_length);
    return true;
}

std::optional<std::string> LspSessionPool::resolve_binary(std::string_view binary_name) {
    if (binary_name.empty()) return std::nullopt;
    std::string bin(binary_name);
    if (bin.find('/') != std::string::npos) {
        if (::access(bin.c_str(), X_OK) == 0) return bin;
        return std::nullopt;
    }
    const char* path_env = std::getenv("PATH");
    if (!path_env) return std::nullopt;
    std::string_view paths(path_env);
    size_t start = 0;
    while (start <= paths.size()) {
        size_t colon = paths.find(':', start);
        if (colon == std::string_view::npos) colon = paths.size();
        std::string_view dir = paths.substr(start, colon - start);
        if (!dir.empty()) {
            std::string candidate = std::string(dir) + "/" + bin;
            if (::access(candidate.c_str(), X_OK) == 0) {
                return candidate;
            }
        }
        if (colon == paths.size()) break;
        start = colon + 1;
    }
    return std::nullopt;
}

const char* LspSessionPool::language_name(SourceLanguage lang) noexcept {
    switch (lang) {
        case SourceLanguage::Cpp:        return "cpp";
        case SourceLanguage::Python:     return "python";
        case SourceLanguage::Rust:       return "rust";
        case SourceLanguage::CSharp:     return "csharp";
        case SourceLanguage::TypeScript: return "typescript";
        case SourceLanguage::JavaScript: return "javascript";
        case SourceLanguage::Go:         return "go";
        case SourceLanguage::Java:       return "java";
        case SourceLanguage::Ruby:       return "ruby";
        case SourceLanguage::Php:        return "php";
        case SourceLanguage::Kotlin:     return "kotlin";
        case SourceLanguage::Swift:      return "swift";
        case SourceLanguage::Scala:      return "scala";
        case SourceLanguage::Lua:        return "lua";
        case SourceLanguage::Zig:        return "zig";
        case SourceLanguage::Haskell:    return "haskell";
        case SourceLanguage::Sql:        return "sql";
        case SourceLanguage::Xaml:       return "xaml";
        case SourceLanguage::BuildFile:  return "build";
        case SourceLanguage::Unknown:    return "unknown";
    }
    return "unknown";
}

const char* LspSessionPool::server_name(SourceLanguage lang) noexcept {
    switch (lang) {
        case SourceLanguage::Cpp:        return "clangd";
        case SourceLanguage::Python:     return "pyright-langserver";
        case SourceLanguage::Rust:       return "rust-analyzer";
        case SourceLanguage::CSharp:     return "csharp-ls";
        case SourceLanguage::TypeScript: return "typescript-language-server";
        case SourceLanguage::JavaScript: return "typescript-language-server";
        case SourceLanguage::Go:         return "gopls";
        default:                         return "";
    }
}

std::string LspSessionPool::default_binary_for(SourceLanguage lang) {
    return server_name(lang);
}

std::vector<std::string> LspSessionPool::default_args_for(SourceLanguage lang) {
    switch (lang) {
        case SourceLanguage::Python:     return {"--stdio"};
        case SourceLanguage::TypeScript: return {"--stdio"};
        case SourceLanguage::JavaScript: return {"--stdio"};
        default:                         return {};
    }
}

bool LspSessionPool::send_notification_locked(LspProcess& proc,
                                              std::string_view method,
                                              std::string_view params_json) {
    if (proc.stdin_fd < 0) return false;
    std::string body = "{\"jsonrpc\":\"2.0\",\"method\":\"" + json_escape(method) +
                       "\",\"params\":" + std::string(params_json) + "}";
    std::string frame = encode_frame(body);
    return write_all_fd(proc.stdin_fd, frame.data(), frame.size());
}

LspResponse LspSessionPool::send_request_locked(LspProcess& proc,
                                                std::string_view method,
                                                std::string_view params_json,
                                                uint32_t timeout_ms) {
    LspResponse resp;
    if (proc.stdin_fd < 0 || proc.stdout_fd < 0) {
        resp.status       = LspStatus::TransportError;
        resp.status_tag   = "TRANSPORT_ERROR";
        resp.error_detail = "LSP stdio pipes closed";
        return resp;
    }

    int64_t req_id = proc.next_id++;
    std::string body = "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(req_id) +
                       ",\"method\":\"" + json_escape(method) +
                       "\",\"params\":" + std::string(params_json) + "}";
    std::string frame = encode_frame(body);
    if (!write_all_fd(proc.stdin_fd, frame.data(), frame.size())) {
        resp.status       = LspStatus::TransportError;
        resp.status_tag   = "TRANSPORT_ERROR";
        resp.error_detail = "Failed writing JSON-RPC request frame";
        return resp;
    }

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    char chunk[4096];
    std::string msg;
    while (std::chrono::steady_clock::now() < deadline) {
        /* The polled per-child RSS cap: sampled at every request boundary and
         * on every poll slice.  Crossing it is a typed kill, never a silent
         * truncation.  RLIMIT_AS is the kernel backstop underneath. */
        if (proc.rss_cap_bytes != 0 && proc.pid > 0) {
            const uint64_t rss_kib = process_vm_rss_kib(proc.pid);
            if (rss_kib != 0 && rss_kib * 1024ull > proc.rss_cap_bytes) {
                resp.status       = LspStatus::TransportError;
                resp.status_tag   = std::string(kNoDataChildRssCap);
                resp.typed_reason = std::string(kNoDataChildRssCap);
                resp.error_detail = "LSP child RSS " + std::to_string(rss_kib) +
                                    " KiB exceeds cap " +
                                    std::to_string(proc.rss_cap_bytes / 1024) +
                                    " KiB; killed and evicted";
                return resp;
            }
        }
        if (decode_frame(proc.read_buffer, msg)) {
            // Skip server notifications that lack an "id" field
            if (msg.find("\"id\"") != std::string::npos) {
                resp.status      = LspStatus::Ok;
                resp.status_tag  = "OK";
                resp.typed_reason = "OK";
                resp.raw_json    = std::move(msg);
                return resp;
            }
            continue;
        }
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) break;

        struct pollfd pfd{};
        pfd.fd     = proc.stdout_fd;
        pfd.events = POLLIN;
        int rc = ::poll(&pfd, 1, static_cast<int>(std::min<int64_t>(remaining, 100)));
        if (rc > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = ::read(proc.stdout_fd, chunk, sizeof(chunk));
            if (n > 0) {
                proc.read_buffer.append(chunk, static_cast<size_t>(n));
            } else if (n == 0) {
                resp.status       = LspStatus::TransportError;
                resp.status_tag   = "TRANSPORT_ERROR";
                resp.error_detail = "LSP server closed stdout";
                return resp;
            }
        } else if (rc > 0 && (pfd.revents & (POLLHUP | POLLERR))) {
            resp.status       = LspStatus::TransportError;
            resp.status_tag   = "TRANSPORT_ERROR";
            resp.error_detail = "LSP server pipe hung up";
            return resp;
        }
    }

    resp.status       = LspStatus::Timeout;
    resp.status_tag   = "TIMEOUT";
    resp.error_detail = "Timed out waiting for LSP JSON-RPC response";
    return resp;
}

void LspSessionPool::close_process_locked(LspProcess& proc) {
    if (proc.stdin_fd >= 0) {
        (void)send_notification_locked(proc, "exit", "{}");
        ::close(proc.stdin_fd);
        proc.stdin_fd = -1;
    }
    if (proc.stdout_fd >= 0) {
        ::close(proc.stdout_fd);
        proc.stdout_fd = -1;
    }
    if (proc.pid > 0) {
        int status = 0;
        if (::waitpid(proc.pid, &status, WNOHANG) == 0) {
            ::kill(proc.pid, SIGTERM);
            ::waitpid(proc.pid, &status, 0);
        }
        proc.pid = -1;
    }
    proc.initialized = false;
    proc.read_buffer.clear();
}

void LspSessionPool::kill_and_close_locked(LspProcess& proc) {
    if (proc.pid > 0) ::kill(proc.pid, SIGKILL);
    if (proc.stdin_fd >= 0) {
        ::close(proc.stdin_fd);
        proc.stdin_fd = -1;
    }
    if (proc.stdout_fd >= 0) {
        ::close(proc.stdout_fd);
        proc.stdout_fd = -1;
    }
    if (proc.pid > 0) {
        int status = 0;
        while (::waitpid(proc.pid, &status, 0) < 0 && errno == EINTR) {
        }
        proc.pid = -1;
    }
    proc.initialized = false;
    proc.read_buffer.clear();
}

LspResponse LspSessionPool::initialize(SourceLanguage lang, std::string_view root_uri, uint32_t timeout_ms) {
    std::lock_guard<std::mutex> lk(mu_);
    const uint8_t key = static_cast<uint8_t>(lang);

    std::string bin_name;
    std::vector<std::string> args;
    auto oit = overrides_.find(key);
    if (oit != overrides_.end()) {
        bin_name = oit->second.command;
        args     = oit->second.args;
    } else {
        bin_name = default_binary_for(lang);
        args     = default_args_for(lang);
    }

    auto resolved = resolve_binary(bin_name);
    if (!resolved.has_value()) {
        LspResponse resp{LspStatus::NoDataBinaryUnavailable,
                         std::string(kNoDataBinaryUnavailable),
                         "",
                         "LSP binary not found on host: " + bin_name,
                         ""};
        resp.typed_reason = std::string(kNoDataServerMissing) + language_name(lang);
        return resp;
    }

    // Close existing session for this language if any
    auto sit = sessions_.find(key);
    if (sit != sessions_.end()) {
        close_process_locked(sit->second);
        sessions_.erase(sit); /* do not count a closed slot against the bound */
    }

    /* Bounded pool: a new session at the capacity evicts the least-recently
     * used one.  The evicted language is remembered so a later request gets
     * `NODATA:lsp-evicted` instead of a silent respawn. */
    const size_t capacity =
        static_cast<size_t>(lsp_env_u64("CYBER_LSP_POOL_CAPACITY", kLspSessionPoolCapacity));
    if (capacity != 0 && sessions_.size() >= capacity) {
        uint8_t victim     = 0;
        bool    have_victim = false;
        {
            SessionLru& lru = session_lru();
            std::lock_guard<std::mutex> reg(lru.mu);
            auto& used = lru.last_used[this];
            uint64_t oldest = 0;
            for (const auto& kv : sessions_) {
                const auto it = used.find(kv.first);
                const uint64_t stamp = it == used.end() ? 0 : it->second;
                if (!have_victim || stamp < oldest) {
                    oldest      = stamp;
                    victim      = kv.first;
                    have_victim = true;
                }
            }
            if (have_victim) {
                used.erase(victim);
                lru.evicted[this].insert(victim);
            }
        }
        if (have_victim) {
            auto vit = sessions_.find(victim);
            if (vit != sessions_.end()) {
                close_process_locked(vit->second);
                sessions_.erase(vit);
            }
        }
    }

    /* Hard per-child cap (default 1 GiB): RLIMIT_AS is the kernel-enforced
     * backstop and the polled VmRSS check is the kill trigger.  When the
     * kernel supports it, a zero-socket Landlock jail is applied too. */
    const uint64_t cap_mib =
        lsp_env_u64("CYBER_LSP_CHILD_RSS_CAP_MIB", kLspChildRssCapBytes >> 20);
    const uint64_t cap_bytes = cap_mib * 1024ull * 1024ull;
    /* 0 disables the RLIMIT_AS backstop (sanitizer builds, or the polled-cap
     * test); unset keeps it equal to the RSS cap. */
    const uint64_t as_bytes =
        lsp_env_u64("CYBER_LSP_RLIMIT_AS_MIB", cap_mib) * 1024ull * 1024ull;
    const bool sandbox_requested = lsp_env_u64("CYBER_LSP_SANDBOX", 1) != 0;
    const bool deny_inet = lsp_env_u64("CYBER_LSP_SECCOMP_NET", 1) != 0;
    const bool sandbox_ok =
        sandbox_requested && cyber::sandbox::query_landlock_abi_version() >= 1;
    cyber::sandbox::LandlockPolicy ll;
    ll.block_network               = true;
    ll.enforce_abi6_scope          = true;
    ll.allow_ro_fallback_on_enosys = false;
    if (sandbox_ok) {
        add_existing_ro(ll.read_only_paths, uri_path_for_sandbox(root_uri));
        add_existing_ro(ll.read_only_paths, fs::path(*resolved).parent_path().string());
        for (const char* p : {"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc",
                              "/proc", "/sys", "/dev", "/opt", "/tmp"}) {
            add_existing_ro(ll.read_only_paths, p);
        }
        /* Scratch is read-write.  If it was already added read-only (it is
         * when root_uri lives under it), drop the read-only rule first:
         * landlock_add_rule rejects a second rule for the same inode. */
        const std::string scratch = "/tmp/opencode";
        ll.read_only_paths.erase(
            std::remove(ll.read_only_paths.begin(), ll.read_only_paths.end(), scratch),
            ll.read_only_paths.end());
        add_existing_ro(ll.read_write_paths, scratch);
    }

    int in_pipe[2]  = {-1, -1};
    int out_pipe[2] = {-1, -1};
    if (::pipe(in_pipe) != 0 || ::pipe(out_pipe) != 0) {
        if (in_pipe[0] >= 0) ::close(in_pipe[0]);
        if (in_pipe[1] >= 0) ::close(in_pipe[1]);
        if (out_pipe[0] >= 0) ::close(out_pipe[0]);
        if (out_pipe[1] >= 0) ::close(out_pipe[1]);
        return LspResponse{LspStatus::TransportError, "TRANSPORT_ERROR", "", "pipe() failed", ""};
    }

    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(resolved->c_str()));
    for (auto& a : args) {
        argv.push_back(a.data());
    }
    argv.push_back(nullptr);

    /* posix_spawn, never a raw fork from this (possibly multithreaded) process.
     * The child-side hardening is reproduced without one: RLIMIT_AS is
     * process-wide, so it is installed around the spawn on a short-lived
     * thread and restored immediately after; Landlock and the seccomp inet
     * filter are per-thread and inherited across exec, so they are applied on
     * that same spawner thread.  posix_spawn's err pipe reports an exec
     * failure synchronously (an errno, not a magic exit code). */
    pid_t pid       = -1;
    int   spawn_err = 0;
    bool  cap_refused = false;
    {
        std::thread spawner([&] {
            struct rlimit prev_as {};
            const bool    have_as = as_bytes != 0 && ::getrlimit(RLIMIT_AS, &prev_as) == 0;
            auto restore = [&] {
                if (have_as) (void)::setrlimit(RLIMIT_AS, &prev_as);
            };
            if (as_bytes != 0) {
                rlimit lim{};
                lim.rlim_cur = static_cast<rlim_t>(as_bytes);
                lim.rlim_max = static_cast<rlim_t>(as_bytes);
                if (::setrlimit(RLIMIT_AS, &lim) != 0) {
                    spawn_err   = errno;
                    cap_refused = true;
                    return;
                }
            }
            if (sandbox_ok && cyber::sandbox::apply_landlock_self(ll, nullptr) != 0) {
                spawn_err = EPERM;
                restore();
                return;
            }
            if (deny_inet && install_inet_socket_filter() != 0) {
                spawn_err = EPERM;
                restore();
                return;
            }

            posix_spawn_file_actions_t fa;
            if (posix_spawn_file_actions_init(&fa) != 0) {
                spawn_err = ENOMEM;
                restore();
                return;
            }
            (void)posix_spawn_file_actions_adddup2(&fa, in_pipe[0], STDIN_FILENO);
            (void)posix_spawn_file_actions_adddup2(&fa, out_pipe[1], STDOUT_FILENO);
            (void)posix_spawn_file_actions_addclose(&fa, in_pipe[0]);
            (void)posix_spawn_file_actions_addclose(&fa, in_pipe[1]);
            (void)posix_spawn_file_actions_addclose(&fa, out_pipe[0]);
            (void)posix_spawn_file_actions_addclose(&fa, out_pipe[1]);
#if defined(__linux__) && defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34))
            (void)posix_spawn_file_actions_addclosefrom_np(&fa, 3);
#endif

            /* Zero-trust child environment: the tool child never inherits a
             * SKIP_* escape hatch; everything else is preserved. */
            const cyber::childenv::ChildEnv child_env(environ);
            const int rc = posix_spawn(&pid, resolved->c_str(), &fa, nullptr,
                                       argv.data(), child_env.data());
            posix_spawn_file_actions_destroy(&fa);
            restore();
            if (rc != 0) {
                pid = -1;
                spawn_err = rc;
                /* ENOMEM/EAGAIN under an active cap is the cap biting. */
                if (as_bytes != 0 && (rc == ENOMEM || rc == EAGAIN)) cap_refused = true;
            }
        });
        spawner.join();
    }

    if (spawn_err != 0) {
        ::close(in_pipe[0]);  ::close(in_pipe[1]);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        LspResponse resp{LspStatus::TransportError,
                         cap_refused ? std::string(kNoDataChildRssCap) : "TRANSPORT_ERROR", "",
                         cap_refused
                             ? std::string("RLIMIT_AS could not be applied: ") +
                                   std::strerror(spawn_err)
                             : std::string("spawn() failed: ") + std::strerror(spawn_err),
                         ""};
        if (cap_refused) resp.typed_reason = std::string(kNoDataChildRssCap);
        return resp;
    }

    ::close(in_pipe[0]);
    ::close(out_pipe[1]);

    LspProcess proc;
    proc.pid           = static_cast<int>(pid);
    proc.stdin_fd      = in_pipe[1];
    proc.stdout_fd     = out_pipe[0];
    proc.rss_cap_bytes = cap_bytes;

    std::string params = "{\"processId\":" + std::to_string(::getpid()) +
                         ",\"rootUri\":\"" + json_escape(root_uri) +
                         "\",\"capabilities\":{}}";
    LspResponse resp = send_request_locked(proc, "initialize", params, timeout_ms);
    if (resp.status_tag == kNoDataChildRssCap) {
        kill_and_close_locked(proc);
        lru_mark_evicted(this, key);
        return resp;
    }
    if (resp.status == LspStatus::Ok) {
        proc.initialized = true;
        (void)send_notification_locked(proc, "initialized", "{}");
        sessions_[key] = std::move(proc);
        lru_touch(this, key);
    } else {
        close_process_locked(proc); /* reaps the child via waitpid */
    }
    return resp;
}

LspResponse LspSessionPool::document_symbol(SourceLanguage lang, std::string_view doc_uri, uint32_t timeout_ms) {
    std::lock_guard<std::mutex> lk(mu_);
    const uint8_t key = static_cast<uint8_t>(lang);
    auto sit = sessions_.find(key);
    if (sit == sessions_.end() || !sit->second.initialized) {
        const bool evicted = lru_was_evicted(this, key);
        LspResponse resp{
            LspStatus::NoDataBinaryUnavailable,
            evicted ? std::string(kNoDataEvicted) : std::string(kNoDataBinaryUnavailable),
            "",
            evicted ? "LSP session was evicted by the bounded pool"
                    : "LSP session not initialized for requested language", ""};
        resp.typed_reason = resp.status_tag;
        return resp;
    }
    lru_touch(this, key);
    std::string params = "{\"textDocument\":{\"uri\":\"" + json_escape(doc_uri) + "\"}}";
    LspResponse resp = send_request_locked(sit->second, "textDocument/documentSymbol", params, timeout_ms);
    if (resp.status_tag == kNoDataChildRssCap) {
        kill_and_close_locked(sit->second);
        sessions_.erase(sit);
        lru_mark_evicted(this, key);
    }
    return resp;
}

LspResponse LspSessionPool::references(SourceLanguage lang,
                                       std::string_view doc_uri,
                                       uint32_t line,
                                       uint32_t character,
                                       uint32_t timeout_ms) {
    std::lock_guard<std::mutex> lk(mu_);
    const uint8_t key = static_cast<uint8_t>(lang);
    auto sit = sessions_.find(key);
    if (sit == sessions_.end() || !sit->second.initialized) {
        const bool evicted = lru_was_evicted(this, key);
        LspResponse resp{
            LspStatus::NoDataBinaryUnavailable,
            evicted ? std::string(kNoDataEvicted) : std::string(kNoDataBinaryUnavailable),
            "",
            evicted ? "LSP session was evicted by the bounded pool"
                    : "LSP session not initialized for requested language", ""};
        resp.typed_reason = resp.status_tag;
        return resp;
    }
    lru_touch(this, key);
    std::string params = "{\"textDocument\":{\"uri\":\"" + json_escape(doc_uri) +
                         "\"},\"position\":{\"line\":" + std::to_string(line) +
                         ",\"character\":" + std::to_string(character) +
                         "},\"context\":{\"includeDeclaration\":true}}";
    LspResponse resp = send_request_locked(sit->second, "textDocument/references", params, timeout_ms);
    if (resp.status_tag == kNoDataChildRssCap) {
        kill_and_close_locked(sit->second);
        sessions_.erase(sit);
        lru_mark_evicted(this, key);
    }
    return resp;
}

void LspSessionPool::shutdown_all() {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [_, proc] : sessions_) {
        close_process_locked(proc);
    }
    sessions_.clear();
}

} // namespace cyber::kg
