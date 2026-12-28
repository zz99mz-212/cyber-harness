#pragma once

/* ============================================================================
 * U06 - P6-sealed cloud-to-local trajectory distillation (Plan 30 §6.6, W8).
 *
 * Expensive cloud reasoning is only worth keeping when it is sealed and when
 * the material may be used.  This module turns sealed trajectories into
 *
 *   L0  few-shot recipes indexed in UniversalMemory + HnswIndex (train only),
 *   L2  disjoint train/holdout JSONL shards under
 *       <root>/{sft,dpo,rlvr}/{train,holdout}.jsonl, and
 *   a SHA-manifested DistillManifest that says exactly what was exported.
 *
 * Hard rules (Anti-Smokescreen Rule 3):
 *   - rights default-deny: a tuple is exported only when rights_class is
 *     OwnerAuthorized or Permissive.  UnknownQuarantine (or anything else,
 *     including an empty string) is rejected and counted, never exported;
 *   - secret material is rejected before any byte reaches disk: every text
 *     field is screened with cyber::history::redact_secrets, and a tuple whose
 *     screen changes any field is dropped whole (never partially redacted into
 *     a shard);
 *   - a tuple needs a 64-hex P6 receipt sha and a non-empty commit_hash.  When
 *     both producer_plane and judge_plane are supplied they must differ
 *     (producer != judge);
 *   - the train/holdout split is a pure function of commit_hash, so a commit
 *     can never appear on both sides: holdout iff commit_hash % 5 == 0;
 *   - holdout recipes are never indexed into UniversalMemory/HnswIndex, so
 *     L0 retrieval cannot leak the evaluation set.
 *
 * Determinism: shards are sorted by (commit_hash, receipt_sha256,
 * prompt_context), the manifest lists shards in path order, and
 * manifest_sha256 is SHA-256 over the canonical manifest payload without the
 * manifest_sha256 field.  Identical tuples (in any input order) produce
 * byte-identical shards and the same manifest_sha256.
 * ========================================================================== */

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::umem {
class UniversalMemory;
}
namespace cyber::ann {
class HnswIndex;
}

namespace cyber::distill {

/* One sealed trajectory.  verified_diff is the positive (SFT/RLVR) target,
 * refused_diff the hard negative (a DPO pair only exists when both are
 * present), oracle_diag the verifier's diagnosis. */
struct DistillTuple {
    std::string receipt_sha256; /* P6 seal receipt, 64-hex */
    std::string commit_hash;    /* disjoint-split key */
    std::string rights_class;   /* OwnerAuthorized | Permissive | UnknownQuarantine */
    std::string prompt_context; /* redacted via secret_scan before export */
    std::string mag_focus;
    std::string verified_diff;  /* positive (SFT/RLVR) */
    std::string refused_diff;   /* hard negative (DPO pair if repaired) */
    std::string oracle_diag;
    /* Optional P6 provenance.  When both are non-empty they must differ. */
    std::string producer_plane;
    std::string judge_plane;
};

enum class Split : uint8_t { Train = 0, Holdout = 1 };

const char* split_name(Split split) noexcept;

/* The one split authority: holdout iff commit_hash % 5 == 0.
 *
 * A commit id is a hex number, and 16 == 1 (mod 5), so the exact residue is
 * the digit sum mod 5 computed incrementally (no truncation, no big integer).
 * A non-hex label is first hashed with SHA-256 and the digest is split the
 * same way.  Empty input is Train: it is not exportable at all (it is
 * rejected as unsealed), so it never reaches a shard. */
Split split_for_commit(std::string_view commit_hash);

/* True only for the two exportable rights classes. */
bool is_exportable_rights(std::string_view rights_class) noexcept;

/* The secret screen used at the export boundary: cyber::history's
 * deterministic redactor (sk-* keys, key assignments, bearer credentials,
 * key-context hex runs).  A tuple whose text is changed by this screen is
 * rejected. */
std::string redact_export_text(std::string_view text);
bool has_secret(std::string_view text);

/* Dimension of the L0 recipe embedding (12-D mathematical index, not
 * spacetime).  The embedding is a deterministic token-hash projection
 * normalized to unit L2: it is a retrieval index, never a learned model. */
inline constexpr size_t kRecipeDim = 12;
std::array<float, kRecipeDim> recipe_embedding(std::string_view text) noexcept;

/* HNSW id for a UniversalMemory unit id: the first 32 bits of the 64-hex id.
 * A collision is detected by the caller (contains) and never overwrites. */
uint32_t recipe_hnsw_id(std::string_view umem_id) noexcept;

struct DistillManifest {
    std::string manifest_sha256;
    /* Empty on success, otherwise a typed "NODATA:<reason>" for the first
     * shard or manifest that could not be written. */
    std::string nodata;
    uint64_t    train_sft{0};
    uint64_t    holdout_sft{0};
    uint64_t    train_dpo{0};
    uint64_t    holdout_dpo{0};
    uint64_t    train_rlvr{0};
    uint64_t    holdout_rlvr{0};
    uint64_t    rejected_quarantine{0};
    uint64_t    rejected_secret{0};
    uint64_t    rejected_unsealed{0};
    uint64_t    recipes_indexed{0};
    uint64_t    recipe_id_collisions{0};
    uint64_t    shard_files{0};
    uint64_t    shard_bytes{0};
};

/* Exports and indexes `tuples` under `distill_dir`.
 *
 * `distill_dir` is the caller-provided root (normally .cyber/distill).
 * `umem` must be open for recipe indexing; when it is not, indexing is
 * skipped (recipes_indexed == 0) while shard export still proceeds.  The
 * HnswIndex must use the same dimension as recipe_embedding() (12).
 *
 * Returns a manifest describing exactly what was written.  Rejected tuples
 * leave no bytes behind: a shard file is written only when it has records, and
 * a managed shard that has no records this run is removed, so a reused root
 * never keeps stale training bytes. */
DistillManifest export_and_index(const std::filesystem::path& distill_dir,
                                 std::span<const DistillTuple> tuples,
                                 umem::UniversalMemory& umem,
                                 ann::HnswIndex& recipe_hnsw);

} // namespace cyber::distill
