#pragma once

/*
 * Clean-room transfer (Plan 31 U37, cut-wire CW_31_15; stacks on Plan 20 §4
 * and `cyber/kg/transfer_ledger.hpp`).
 *
 * A cross-repo transfer never moves source text. It moves a *behavioral* Spec
 * IR: the I/O contract, the complexity bounds and the invariants of a symbol,
 * and nothing else. The target language is then synthesized from that IR and
 * the result must clear two independent gates before it may be written:
 *
 *   1. the 40-character verbatim-run firewall (this file), and
 *   2. the differential I/O equivalence oracle (`polyglot_synth.hpp`).
 *
 * Honesty rules encoded here:
 *   - Rights are default-deny. A source whose rights basis is missing or
 *     `UnknownQuarantine` is refused with `NODATA:rights-denied`; an unknown
 *     rights-class *name* on an IR is refused the same way. Quarantine is never
 *     upgraded by a commit message, a symbol name or a caller flag.
 *   - `CleanRoomSpecIr::behavioral_spec_json` is behavior only. `extract_cleanroom_ir`
 *     lints it for raw-code shape (`validate_behavioral_spec`) and refuses
 *     contaminated specs instead of storing them.
 *   - Empty evidence is NODATA, never a pass: an empty commit is
 *     `NODATA:source-commit-missing`, an absent repo is
 *     `NODATA:source-not-found`, an absent symbol is `NODATA:symbol-not-found`.
 */

#include "cyber/workspace.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::transfer {

/* The 40-char verbatim-run bar (Plan 08 §5 / R12 §2; same bar as
 * cyber::kg::kMaxUnlicensedCopiedRun). */
inline constexpr std::size_t kCleanRoomWindow = 40;

/* Behavioral Spec IR. `behavioral_spec_json` is a pure I/O contract plus
 * complexity bounds and invariants - it must never contain raw source. */
struct CleanRoomSpecIr {
    std::string ir_id;
    std::string source_repo_uid;
    std::string source_commit;
    std::string source_rights_class;
    std::string behavioral_spec_json; // NO raw code
    std::vector<std::string> property_invariants;
    std::string ir_sha256;
};

/* One extractable symbol of a source repo: its behavioral contract and the
 * invariants that contract promises. */
struct CleanRoomSymbol {
    std::string symbol_uid;
    std::string behavioral_spec_json;
    std::vector<std::string> property_invariants;
};

/* One source repo as the extractor sees it. `rights` defaults to
 * `UnknownQuarantine`, not owned - i.e. default-deny. */
struct CleanRoomSource {
    std::string repo_uid;
    std::string commit;
    workspace::RightsBasis rights{};
    std::vector<CleanRoomSymbol> symbols;
};

/* Explicit catalog. There is deliberately no global mutable catalog: the
 * caller owns the sources and the extractor is a pure function of them. */
class CleanRoomCatalog {
public:
    /* Throws std::invalid_argument on a duplicate repo_uid or empty repo_uid. */
    void add_source(CleanRoomSource source);

    const CleanRoomSource* find(std::string_view repo_uid) const;

    std::size_t size() const noexcept { return sources_.size(); }

private:
    std::map<std::string, CleanRoomSource> sources_;
};

/* Stable attribution names: "OwnerAuthorized" | "Permissive" | "UnknownQuarantine". */
const char* rights_class_label(workspace::RightsClass cls) noexcept;

/* Inverse of rights_class_label. Accepts the canonical spelling and its
 * lowercase form. Unknown text returns nullopt (and every caller treats that
 * as deny). */
std::optional<workspace::RightsClass> parse_rights_class(std::string_view name) noexcept;

/* Rights policy of the destination of a transfer. A destination that has not
 * declared copyleft compatibility is `Closed`: CopyleftGpl source may never
 * egress into it (Plan 31 §7.7 / CW_31_39). */
enum class TargetRights : std::uint8_t {
    Closed = 0,      /* proprietary / operator-owned / permissive target */
    CopyleftGpl = 1, /* the destination itself is GPL-licensed */
};

/*
 * Copyleft-aware transfer rights gate over the rights-class *name* an IR
 * carries (the CyberPackRightsPolicyV2 vocabulary plus the workspace
 * attribution names):
 *
 *   OperatorOwned / OwnerAuthorized / PermissiveOss / Permissive -> ok
 *   CopyleftGpl -> ok only into a CopyleftGpl target, else denied
 *   UnknownQuarantine, an unknown name, or empty    -> denied
 *
 * Denial is `NODATA:rights-denied`; the pipeline receipt records it as
 * `RED:rights-denied` and writes zero bytes. Quarantine is never promoted and
 * a copyleft obligation is never dropped by a rename.
 */
std::expected<void, std::string> rights_gate_for_transfer(
    std::string_view source_rights_class,
    TargetRights target = TargetRights::Closed);

/*
 * Default-deny transfer rights gate.
 *   OwnerAuthorized / Permissive -> ok
 *   UnknownQuarantine           -> unexpected("NODATA:rights-denied")
 * Everything else is refused. `operator_owned` does not override quarantine
 * here: transfer is an export-shaped purpose (AGENTS.md law 6).
 */
std::expected<void, std::string> rights_gate(const workspace::RightsBasis& basis);

/* Same gate driven by the class *name* carried on an IR. An unparsable name is
 * denied, never treated as permissive. */
std::expected<void, std::string> rights_gate_for_class(std::string_view rights_class);

/*
 * Structural lint: the spec must be a JSON object and must not smuggle code.
 * Refused: unparsable JSON (NODATA:spec-unparsable-json), forbidden keys
 * (source_code, code, body, implementation, snippet, verbatim, patch, diff,
 * raw_code) at any depth, and fenced code blocks in string values
 * (RED:spec-contains-raw-code). This is a shape check, not a proof of
 * behaviorality; the differential oracle is the proof of the rest.
 */
std::expected<void, std::string> validate_behavioral_spec(std::string_view spec_json);

/* SHA-256 over the length-prefixed canonical IR tuple. */
std::string compute_ir_sha256(const CleanRoomSpecIr& ir);

/*
 * RightsAndLicenseGate -> SpecIrExtraction. Never returns raw code: the IR
 * carries only the behavioral contract handed in by the catalog.
 */
std::expected<CleanRoomSpecIr, std::string> extract_cleanroom_ir(
    const CleanRoomCatalog& catalog,
    std::string_view source_repo_uid,
    std::string_view symbol_uid);

/*
 * O(N + M) expected-time 40-character verbatim-run firewall.
 *
 * A rolling polynomial hash indexes every 40-char window of `source_code`;
 * every 40-char window of `generated_code` is hashed in O(1) and only hash
 * hits are confirmed byte-for-byte. On a confirmed verbatim run the function
 * returns false and, when `offending_run` is non-null, stores the exact
 * 40-byte run (a substring of both inputs). Inputs shorter than 40 bytes
 * cannot carry a 40-char run and return true.
 *
 * Exact bytes only: no whitespace folding, no identifier renaming, no
 * normalization. An independently structured equivalent passes because its
 * 40-char windows genuinely differ.
 */
bool passes_40char_cleanroom_firewall(std::string_view source_code,
                                     std::string_view generated_code,
                                     std::string* offending_run = nullptr);

} // namespace cyber::transfer
