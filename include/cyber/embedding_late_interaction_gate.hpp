#pragma once

/* ============================================================================
 * embedding_late_interaction_gate — opt-in, fail-closed production seam for
 * multi-vector late-interaction (ColBERT-like MaxSim) embedding retrieval with
 * exact byte accounting and f32/binary/int8/int4 codecs.
 *
 * New owned module (P2-E4). Classical deterministic CPU C++23 only; no
 * external dependencies (internal SHA-256). Default configuration is OFF:
 * every operation is a bit-for-bit identity pass-through until enabled and
 * the index/config are explicitly sealed over canonical serialized bytes.
 *
 * Fail-closed (typed NODATA:<reason>, no result) on: wrong dimensions/chunk
 * counts/rows, non-finite inputs, unsealed or tampered config/index,
 * size-limit violations, mismatched codec, null pointers.
 *
 * Registration/wiring notes (P2-E4): private compiled/tested only. Promotion
 * requires a separate lane to (1) register module + test in Make/CMake and
 * provenance/build registry, (2) add an opt-in default-off call path
 * (CLI/MCP/workspace retrieval) with canary + cut-wire observation,
 * (3) live A/B + independent judge receipts before any default-on change.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::retrieval_late {

inline constexpr uint32_t kMaxDim     = 2048;
inline constexpr uint32_t kMaxK       = 16;
inline constexpr uint32_t kMaxRows    = 100000;
inline constexpr uint32_t kMaxTotal   = 100000;

enum class Codec : uint32_t { F32 = 0, Binary = 1, Int8 = 2, Int4 = 3 };

std::string sha256_hex(std::string_view data);
const char* codec_name(Codec c);

struct LateConfig {
    bool enabled = false; /* master default OFF */
    Codec codec = Codec::F32;
    uint32_t max_dim  = kMaxDim;
    uint32_t max_k    = kMaxK;
    uint32_t max_rows = kMaxRows;
    std::string sha256; /* sealed canonical config hash; required when enabled */
};
void seal_late_config(LateConfig& cfg);
bool verify_late_config(const LateConfig& cfg, std::string* reason = nullptr);

/* Serialized sealed multi-vector index. Rows are K x dim chunk vectors. */
struct LateIndex {
    bool ok = false;
    std::string reason;
    uint32_t rows = 0;
    uint32_t dim = 0;
    uint32_t k = 0;
    Codec codec = Codec::F32;
    uint32_t header_bytes = 0;
    uint64_t mean_bytes = 0;
    uint64_t table_bytes = 0;
    uint64_t payload_bytes = 0;
    uint64_t total_bytes = 0;
    std::vector<float> mean;      /* dim (binary/int8/int4 centering) */
    std::vector<float> lo, hi;    /* dim each (int8/int4 tables) */
    std::vector<float> raw;       /* rows*k*dim for F32 */
    std::vector<uint8_t> packed;  /* packed payload for other codecs */
    std::string sha256;           /* seal over canonical serialization */
};

struct LateIndexBuildConfig {
    uint32_t max_dim  = kMaxDim;
    uint32_t max_k    = kMaxK;
    uint32_t max_rows = kMaxRows;
};

LateIndex build_late_index(const float* rows, uint32_t n_rows, uint32_t k, uint32_t dim,
                           Codec codec, const LateIndexBuildConfig& cfg = {});
std::vector<uint8_t> serialize_late_index(const LateIndex& idx);
bool verify_late_index(const LateIndex& idx, std::string* reason = nullptr);

/* Byte-exact identity/compressed encode batch (for default-off seam tests). */
struct LateEncodeBatch {
    bool ok = false;
    bool identity = false;
    std::string reason;
    uint32_t rows = 0, k = 0, dim = 0;
    uint64_t input_bytes = 0, header_bytes = 0, mean_bytes = 0, table_bytes = 0;
    uint64_t payload_bytes = 0, total_bytes = 0;
    std::vector<float> raw;
    std::vector<float> mean, lo, hi;
    std::vector<uint8_t> packed;
    std::string index_sha256;
};

struct ScoreResult {
    bool ok = false;
    bool identity = false;
    std::string reason;
    std::vector<double> scores;
};

/* Opt-in gate facade. Disabled by default => identity copies. */
class LateGate {
public:
    LateGate() = default;
    explicit LateGate(LateConfig cfg) : cfg_(std::move(cfg)) {}
    const LateConfig& config() const noexcept { return cfg_; }
    bool enabled() const noexcept { return cfg_.enabled; }

    /* Identity (copies input floats, exact bytes) when disabled. */
    LateEncodeBatch encode(const float* rows, uint32_t n_rows, uint32_t k, uint32_t dim) const;

    /* Identity (copies raw_scores) when disabled; enabled computes MaxSim over
       a verified/sealed index with matching codec/dim/k. */
    ScoreResult maxsim_search(const std::vector<double>& raw_scores, const LateIndex& idx,
                              const float* query_chunks, uint32_t q_k, uint32_t q_dim) const;

private:
    LateConfig cfg_;
};

struct LateGateSelfCheck {
    bool ok = false;
    int checks_passed = 0;
    int checks_failed = 0;
    std::vector<std::string> details;
};
LateGateSelfCheck run_late_gate_canary();

} // namespace cyber::retrieval_late
