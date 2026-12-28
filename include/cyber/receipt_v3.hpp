#pragma once

/* ============================================================================
 * Plan 11 §2 canonical receipt schema: `cyber.receipt.v3`
 *
 * One strict JSON validator plus a canonical serializer/sealer for the single
 * receipt definition in `plans/plans/11-MASTER-REQ-REGISTER-CUTWIRES-AND-RECEIPT-SCHEMAS.md`
 * §2.
 *
 * Non-gameable rules enforced here:
 *   - schema is exactly `cyber.receipt.v3`; a `cyber.receipt.v2` document (or
 *     any other schema) is refused, never silently relabelled;
 *   - every required block is present as a full object or as a typed
 *     `NODATA:<reason>` absence (a bare `NODATA` has no reason and is refused);
 *   - producer_plane != judge_plane (producer != judge); optional
 *     judge/producer binary and agent SHA fields must also differ when both
 *     sides exist, else RED:judge-producer-collision;
 *   - no bare `GREEN` verdict/label is accepted, and every strict-provenance
 *     verdict requires 64-hex producer_sha256 and 40-hex git_rev;
 *   - all digest fields are 64-hex; receipt_sha256 must equal SHA-256 over the
 *     canonical receipt body (the fixed Plan §2 key order, excluding
 *     receipt_sha256 itself);
 *   - HMAC material is allowed only inside the `signature` block;
 *   - unknown top-level/private fields are refused (extensions belong in
 *     `metrics[]` payloads).
 *
 * Deterministic canonicalization: field order is the Plan §2 order, objects
 * are compact (no insignificant whitespace), strings use the shared compact
 * escape table and numbers use the same 12-digit formatter as the pipeline
 * emitter. `build_receipt_v3` / `seal_receipt_v3` canonicalize a body and
 * append `receipt_sha256` last; `validate_receipt_v3` recomputes it.
 * ========================================================================== */

#include "cyber/json_lite.hpp"

#include <string>
#include <string_view>

namespace cyber::metrology {

inline constexpr std::string_view kReceiptV3Schema = "cyber.receipt.v3";
inline constexpr std::string_view kReceiptV2Schema = "cyber.receipt.v2";
inline constexpr std::string_view kReceiptJudgeCollisionVerdict =
    "RED:judge-producer-collision";

/* Shape predicates shared by the validator and emitters. */
bool is_receipt_hex64(std::string_view s) noexcept;
bool is_receipt_git_rev(std::string_view s) noexcept;
bool is_receipt_hns_id(std::string_view s) noexcept;
/* True for `NODATA:<non-empty reason>` (whitespace-only reason is refused). */
bool is_typed_nodata(std::string_view s) noexcept;
/* True for a bare/empty `NODATA` (missing reason) - always refused. */
bool is_bare_nodata(std::string_view s) noexcept;
/* True for a bare `GREEN` label (case-insensitive, surrounding space trimmed). */
bool is_bare_green(std::string_view s) noexcept;

/* Strict validation of one complete receipt.v3 JSON document. On failure
 * returns false and writes a typed error string to `err_out` (if non-null). */
bool validate_receipt_v3(const std::string& json, std::string* err_out = nullptr);
bool validate_receipt_v3(const cyber::json::Value& document,
                         std::string* err_out = nullptr);

/* Canonical JSON body (fixed Plan §2 key order, receipt_sha256 excluded) for a
 * receipt document/body. Field validation covers every non-digest field. */
bool canonical_receipt_v3_body(const std::string& json, std::string* body_out,
                               std::string* err_out = nullptr);

/* Build/seal: `body_json` is a JSON object carrying every required field
 * except that `receipt_sha256` may be omitted (or is ignored/replaced). The
 * body is validated, canonicalized in fixed Plan §2 key order, SHA-256 is
 * computed over those canonical bytes, and the canonical document with
 * `receipt_sha256` appended is returned. `out_sha256` optionally receives the
 * computed digest. */
bool build_receipt_v3(const std::string& body_json, std::string* sealed_json_out,
                      std::string* err_out = nullptr);
bool seal_receipt_v3(const std::string& body_json, std::string* sealed_json_out,
                     std::string* err_out = nullptr);
bool seal_receipt_v3(const std::string& body_json, std::string* sealed_json_out,
                     std::string* out_sha256, std::string* err_out);

/* Computes SHA-256 over the canonical body of `body_json` (receipt_sha256
 * excluded) and returns it via `sha256_out`. Does not require the digest. */
bool receipt_v3_body_sha256(const std::string& body_json, std::string* sha256_out,
                            std::string* err_out = nullptr);

/* Structural verification of `verification/receipt.v3.json` against the
 * compiled required top-level fields, strict block/provenance property names,
 * and object/NODATA block shapes. No external JSON-Schema dependency: failure
 * is a deterministic `RED:SCHEMA_MISMATCH:<detail>` (or INVALID_JSON). */
bool validate_receipt_v3_schema_json(const std::string& schema_json,
                                     std::string* err_out = nullptr);

/* v2 -> v3 migration: accepts a legacy `cyber.receipt.v2` JSON document and
 * emits a sealed `cyber.receipt.v3` document. Every v2 field (including
 * metrics[] payloads, cutwire_proofs, prev_receipt_sha256 and optional
 * identity fields) is preserved; missing v3 blocks are filled with the Plan
 * section 2 typed NODATA defaults (never inferred), and receipt_sha256 is
 * recomputed over the canonical v3 body. A v3 document is refused rather than
 * relabelled; producer/judge collisions are refused with
 * RED:judge-producer-collision. */
bool migrate_receipt_v2_to_v3(const std::string& v2_json,
                              std::string* migrated_json_out,
                              std::string* err_out = nullptr);

}  // namespace cyber::metrology
