#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::ingest {

enum class RecordRole : uint8_t {
  User = 0, Assistant = 1, Reasoning = 2, System = 3, Goal = 4
};

enum class RecordKind : uint8_t {
  Message = 0, FinalAnswer = 1, Commentary = 2, AutoDispatch = 3,
  CronMonitor = 4, SubagentDispatch = 5, GoalCharter = 6, Summary = 7
};

struct NormalizedRecord {
  std::string source_kind;       // "opencode_v2" | "codex" | "antigravity" | "agent_memory"
  std::string source_path;
  std::string project_root;      // Canonicalized path or "UNSCOPED"
  std::string target_project;    // Cross-directory target repo extracted from prompt/session metadata
  std::string session_id;
  std::string parent_session_id;
  RecordRole  role{RecordRole::User};
  RecordKind  kind{RecordKind::Message};
  int64_t     ts_ms{0};          // Strictly normalized epoch ms (ns/1e6, us/1e3, s*1e3)
  std::string clean_text;        // Unwrapped (<USER_REQUEST>/IDE header stripped), redacted O(N)
  std::string metadata_json;     // Preserves stripped IDE context, phase, agent_role, model_id
  uint64_t    source_rowid{0};
  uint64_t    source_ordinal{0};
  uint64_t    source_byte_off{0};
};

struct WatermarkState {
  int64_t  file_inode{0};
  int64_t  file_size{0};
  int64_t  file_mtime_ns{0};
  int64_t  last_rowid{0};
  int64_t  last_ts_ms{0};
  int64_t  last_ordinal{0};
  int64_t  last_byte_off{0};
};

struct IngestBatchStats {
  uint64_t records_emitted{0};
  uint64_t records_deduped{0};
  uint64_t records_quarantined{0};
  uint64_t auto_dispatches_tagged{0};
  uint64_t peak_rss_mib{0};
  uint64_t elapsed_ms{0};
  std::string nodata_notes;      // e.g. "NODATA:codex:rollout-zst-compressed:8987"
};

// Pure streaming adapter interface: NEVER materializes full DBs in RAM!
class IAgentDbAdapter {
public:
  virtual ~IAgentDbAdapter() = default;
  virtual std::string_view adapter_name() const noexcept = 0;
  // Auto-discovers canonical stores under user_home without scanning locked telemetry/test fixtures
  virtual std::vector<std::filesystem::path> discover(const std::filesystem::path& user_home) const = 0;
  // Streams strictly rows newer than `wm` in chunks, invoking `on_record` per normalized item.
  // Must honor kMaxBatchRows = 5000 commit boundary and U08 airlock screening.
  virtual IngestBatchStats stream_delta(
      const std::filesystem::path& source_path,
      const WatermarkState& wm,
      WatermarkState* out_new_wm,
      const std::function<void(NormalizedRecord&&)>& on_record,
      const std::function<void(std::string_view reason, std::string_view sample)>& on_quarantine) const = 0;
};

// ---------------------------------------------------------------------------
// [EXT] Registry and batch constants.  The ABI above is Plan 30 §9.2.1
// verbatim; the declarations below are the minimal extension needed so the
// built-in adapters have a registered, name-addressable production call path.
// ---------------------------------------------------------------------------

// Commit boundary: a stream_delta call stops after this many rows and leaves
// `out_new_wm` at the last row it handled, so the consumer can commit and
// resume without ever losing or double-counting a row.
inline constexpr std::size_t kMaxBatchRows = 5000;

// Ordered list of built-in adapters (never null entries).  Stable for the
// lifetime of the process.
std::vector<const IAgentDbAdapter*> builtin_agent_db_adapters();

// Adapter whose `adapter_name()` equals `name`, or nullptr (typed absence).
const IAgentDbAdapter* find_agent_db_adapter(std::string_view name);

} // namespace cyber::ingest
