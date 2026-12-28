#pragma once

/*
 * U20 - architectural entropy ratchet (Plan 30 §6.20).
 *
 * Computes the receipted 5-metric Architectural Health Vector:
 *
 *   1. unreachable_prod_symbols   flow_graph BFS from shipped entrypoints
 *   2. built_only_module_count    production .cpp files with no reachable symbol
 *   3. sheaf_h1_obstructions      CellularSheaf cross-plane H^1 contradictions
 *   4. duplicate_mechanism_pairs  token-cosine > threshold inside one plane
 *   5. orphaned_cli_flags         Betti-WiringNet: declared but never parsed
 *
 * The ratchet is monotone non-increasing: a later observation may lower a
 * metric, never raise it. A raise is a typed block (RED:<metric>-regression)
 * that a MergeQueue must refuse. A metric that cannot be computed is a typed
 * NODATA, which is never treated as a pass. Duplicate mechanisms are a WARN
 * (refactor-in-place required) rather than a hard block, matching §6.20.
 *
 * Every scan is deterministic: discovered files are sorted, pairs are sorted,
 * and the JSON projection is canonical.
 */

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::arch {

class MacroArchGraph;

/* One metric value: a real number, or a typed absence with a reason. */
struct EntropyMetric {
    std::optional<uint64_t> value;
    std::string nodata; /* non-empty only when value is absent */

    bool ok() const noexcept { return value.has_value(); }
    static EntropyMetric of(uint64_t v);
    static EntropyMetric absent(std::string reason);
    std::string to_json() const;
};

struct EntropyVector {
    EntropyMetric unreachable_prod_symbols;
    EntropyMetric built_only_module_count;
    EntropyMetric sheaf_h1_obstructions;
    EntropyMetric duplicate_mechanism_pairs;
    EntropyMetric orphaned_cli_flags;

    /* Canonical sorted JSON object (NODATA metrics are JSON strings). */
    std::string to_json() const;
    /* Every typed absence in metric order, e.g. "NODATA:sheaf-unavailable". */
    std::vector<std::string> nodata() const;
};

struct EntropyScanInputs {
    std::string repo_root;
    /* Relative production files. Empty means discover src/ and include/. */
    std::vector<std::string> files;
    /* Explicit H^1 override (a caller that already ran the sheaf audit).
     * When absent the scan solves the InternedCellularSheaf over the MAG that
     * is available; `sheaf_nodata` is used only when no MAG can be built. */
    std::optional<uint64_t> sheaf_h1_obstructions;
    std::string sheaf_nodata = "NODATA:sheaf-unavailable";
    double duplicate_threshold = 0.85;
    size_t duplicate_min_tokens = 40;
    size_t max_files = 20000;

    /* A prebuilt MACRO/MAG input. When set it is the sheaf domain; when null
     * the scan uses the flow-projected MAG it builds from the production
     * files. The MAG carries the planes (master_plane) and the ABI/schema
     * invariants the sheaf restricts. */
    const MacroArchGraph* mag = nullptr;
    /* Spectral rank tolerance for the H^1 solve. A solve whose spectral gap
     * is too small to trust (report.h1_clamped) becomes a typed NODATA, never
     * a fabricated exact rank. */
    double sheaf_rank_tol = 1e-9;
    /* Deterministic edge-seeded sheaf window (0 = no limit). Bounds the dense
     * SVD across the MAG's 3-channel stalks, mirroring the R5 audit. */
    size_t sheaf_max_nodes = 64;
    size_t sheaf_max_edges = 192;
};

struct DuplicatePair {
    std::string a;
    std::string b;
    double cosine = 0.0;
};

struct EntropyScan {
    EntropyVector vector;
    std::vector<std::string> unreachable_symbols;
    std::vector<std::string> built_only_modules;
    std::vector<DuplicatePair> duplicate_pairs;
    std::vector<std::string> orphaned_cli_flags;
    std::vector<std::string> nodata;
};

/* Runs one full scan. Missing inputs are typed NODATA, never zero. */
EntropyScan scan_entropy(const EntropyScanInputs& inputs);

/* Deterministic production file discovery: src/ and include/ recursive,
 * C/C++ extensions, excluding tests/build/vendor directories. Sorted. */
std::vector<std::string> discover_production_files(const std::string& repo_root,
                                                  size_t max_files = 20000);

/* Monotone non-increasing ratchet over EntropyVector. */
class EntropyRatchet {
public:
    enum class Status { Pass, Warn, Blocked, NoData };

    struct Verdict {
        Status status = Status::NoData;
        /* "OK", "WARN:duplicate-mechanism", "RED:unreachable-symbol-regression",
         * "RED:built-only-module-regression", "RED:sheaf-h1-regression",
         * "RED:orphaned-cli-flag-regression" or "NODATA:<reason>". */
        std::string code;
        std::string detail;
        EntropyVector observed;
        EntropyVector accepted; /* ratchet state after this observation */
    };

    explicit EntropyRatchet(EntropyVector baseline = {});

    /* Loads a receipted baseline. A present receipt that does not match the
     * payload fails closed with NODATA:ratchet-receipt-mismatch. */
    static std::optional<EntropyRatchet> load(const std::filesystem::path& json_path,
                                             std::string* err = nullptr);
    bool save(const std::filesystem::path& json_path, std::string* err = nullptr) const;

    const EntropyVector& baseline() const noexcept { return baseline_; }

    /* Observe a new vector. On Pass/Warn the baseline ratchets down to the
     * per-metric minimum; on Blocked/NoData it is left untouched. */
    Verdict observe(const EntropyVector& current);

    /* SHA-256 over the canonical payload (baseline without the receipt). */
    std::string receipt_sha256() const;
    std::string to_json() const;

    static const char* status_name(Status status) noexcept;

private:
    EntropyVector baseline_;
};

} // namespace cyber::arch
