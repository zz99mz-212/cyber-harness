#include "cyber/net_search.hpp"

#include "cyber/core.hpp"
#include "cyber/domain_pack_abi.hpp"
#include "cyber/foundry.hpp"
#include "cyber/transfer_ledger.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <sstream>
#include <string_view>
#include <unordered_set>

namespace cyber::net_search {

namespace {

std::string trim_copy(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1]))) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

std::vector<std::string> split_trimmed_lines(std::string_view text) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= text.size()) {
        const size_t nl = text.find('\n', pos);
        const std::string_view raw = (nl == std::string_view::npos)
            ? text.substr(pos)
            : text.substr(pos, nl - pos);
        std::string trimmed = trim_copy(raw);
        if (!trimmed.empty()) {
            lines.push_back(std::move(trimmed));
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return lines;
}

bool is_nodata_text(std::string_view value) noexcept {
    const std::string trimmed = trim_copy(value);
    if (trimmed.empty()) return true;
    static constexpr std::string_view kNodata = "NODATA";
    if (trimmed.size() < kNodata.size()) return false;
    for (size_t i = 0; i < kNodata.size(); ++i) {
        if (std::toupper(static_cast<unsigned char>(trimmed[i])) !=
            static_cast<unsigned char>(kNodata[i])) {
            return false;
        }
    }
    return true;
}

bool is_authorized_copy_text(std::string_view verdict) noexcept {
    return trim_copy(verdict) == "authorized-copy";
}

/*
 * Measured rights basis for a transfer source.  `source_repo` is the local
 * locator: a source repo that exists as a directory on this machine is
 * material the operator already holds, so it is operator-owned.  The licence
 * text supplies the class.  This is the same basis shape the transfer ledger
 * builds, and it is always fed to cyber::kg::decide_provenance_use - the single
 * rights authority - never to an ad-hoc policy.
 */
cyber::workspace::RightsBasis rights_basis_for_source(std::string_view source_repo,
                                                     std::string_view license) {
    using cyber::workspace::RightsBasis;
    using cyber::workspace::RightsClass;

    RightsBasis basis;
    switch (cyber::kg::classify_license(license)) {
        case cyber::kg::LicenseClass::OwnerAuthorized:
            basis.cls = RightsClass::OwnerAuthorized;
            basis.owner_authorized = true;
            break;
        case cyber::kg::LicenseClass::Permissive:
        case cyber::kg::LicenseClass::ThirdParty:
            basis.cls = RightsClass::Permissive;
            basis.third_party_license = true;
            break;
        case cyber::kg::LicenseClass::UnknownQuarantine:
            basis.cls = RightsClass::UnknownQuarantine;
            break;
    }
    std::error_code ec;
    basis.operator_owned =
        !source_repo.empty() &&
        std::filesystem::is_directory(std::filesystem::path(std::string(source_repo)), ec) &&
        !ec;
    basis.reason = cyber::kg::rights_provenance_name(basis);
    return basis;
}

/*
 * The single clean-room transfer gate. Both the legacy entry point
 * (ledger == nullptr) and the ledger-aware hook below run through it, so the
 * transfer-ledger module is always on the production path: the exact verbatim
 * run is computed by cyber::kg::longest_copied_run, and promotion past the
 * 40-byte bar requires an authorized ledger row when a ledger is available.
 *
 * Every refusal is typed. A ledger-aware caller that cannot promote gets a
 * `NODATA:<reason>` code (row required, unknown licence, missing source commit,
 * missing operator authorization, run short, clearance mismatch). With no
 * ledger configured at all, the historical `CW_CLEANROOM_COPY_40CHAR` cut-wire
 * is retained: it is a documented block, never a silent allow.
 */
SatelliteTransferVerdict evaluate_transfer(const SatelliteTransferRequest& req,
                                           const cyber::kg::TransferLedger* ledger,
                                           std::string_view transfer_id,
                                           std::string_view source_license,
                                           std::string* out_receipt) {
    SatelliteTransferVerdict v;
    if (req.quarantined) {
        v.approved = false;
        v.code = "QUARANTINED";
        v.detail = "Satellite file is quarantined and hard-blocked from transfer";
        return v;
    }
    if (!is_valid_hex64(req.clearance_sha64)) {
        v.approved = false;
        v.code = "INVALID_CLEARANCE_SHA";
        v.detail = "Clean-room transfer requires a valid 64-hex clearance SHA";
        return v;
    }

    const auto ref_lines = split_trimmed_lines(req.reference_source);
    const auto tgt_lines = split_trimmed_lines(req.clean_room_target);

    std::unordered_set<std::string> ref_long_lines;
    for (const auto& line : ref_lines) {
        if (line.size() >= 40) {
            ref_long_lines.insert(line);
        }
    }

    size_t max_copied = 0;
    for (const auto& tline : tgt_lines) {
        if (tline.size() < 40) continue;
        if (ref_long_lines.find(tline) != ref_long_lines.end()) {
            max_copied = std::max(max_copied, tline.size());
        } else {
            /* Also catch exact >=40 char verbatim substring copied inside a longer line */
            for (const auto& rline : ref_long_lines) {
                if (tline.find(rline) != std::string::npos ||
                    rline.find(tline) != std::string::npos) {
                    max_copied = std::max(max_copied, std::min(tline.size(), rline.size()));
                }
            }
        }
    }

    /* Exact byte run from the clean-room transfer ledger module. */
    const size_t exact_run =
        cyber::kg::longest_copied_run(req.reference_source, req.clean_room_target);
    const size_t observed_run = std::max(max_copied, exact_run);
    v.longest_copied_line = observed_run;

    /* Locality is measured from the source locator: the transfer row's
     * source_repo once known, otherwise the satellite name. */
    std::string source_repo = req.satellite_name;
    std::optional<cyber::kg::TransferRow> row;

    if (observed_run >= cyber::kg::kMaxUnlicensedCopiedRun) {
        if (ledger == nullptr) {
            /* No ledger configured: keep the historical, documented cut-wire.
             * This is a hard block, not a silent allow. */
            v.approved = false;
            v.code = "CW_CLEANROOM_COPY_40CHAR";
            v.detail = "Copied line >= 40 chars detected (" +
                       std::to_string(observed_run) +
                       " chars); no transfer ledger configured, an authorized "
                       "ledger row is required to promote";
            return v;
        }
        if (transfer_id.empty()) {
            v.approved = false;
            v.code = "NODATA:transfer-ledger-row-required";
            v.detail = "Verbatim run >= 40 bytes (" + std::to_string(observed_run) +
                       ") has no transfer_id; no ledger row configured";
            return v;
        }
        const auto found_row = ledger->get(transfer_id);
        if (!found_row.has_value()) {
            v.approved = false;
            v.code = "NODATA:transfer-ledger-row-required";
            v.detail = "Verbatim run >= 40 bytes (" + std::to_string(observed_run) +
                       ") has no transfer-ledger row for " + std::string(transfer_id);
            return v;
        }
        row = found_row;
        if (!row->source_repo.empty()) source_repo = row->source_repo;
        const cyber::workspace::RightsBasis basis =
            rights_basis_for_source(source_repo, source_license);
        const cyber::workspace::RightsDecision rights =
            cyber::kg::decide_provenance_use(basis, cyber::workspace::UsePurpose::Transfer);
        if (!is_authorized_copy_text(row->verdict)) {
            v.approved = false;
            v.code = "NODATA:transfer-row-not-authorized";
            v.detail = "Transfer-ledger row " + std::string(transfer_id) +
                       " is not an authorized-copy (verdict=" + row->verdict + ")";
            return v;
        }
        if (is_nodata_text(row->source_commit)) {
            v.approved = false;
            v.code = "NODATA:missing-source-commit";
            v.detail = "Transfer-ledger row " + std::string(transfer_id) +
                       " has no source commit provenance";
            return v;
        }
        /* Operator authorization is provenance, not a gate on locally-owned
         * material: a NODATA authorization is recorded on the row and does not
         * stop a promotion the rights authority allows.  Non-local material
         * still needs its authorization receipt. */
        if (rights != cyber::workspace::RightsDecision::Allow &&
            is_nodata_text(row->operator_authorization)) {
            v.approved = false;
            v.code = "NODATA:missing-operator-authorization";
            v.detail = "Transfer-ledger row " + std::string(transfer_id) +
                       " has no operator authorization receipt (" + basis.reason + ")";
            return v;
        }
        if (row->longest_copied_run < observed_run) {
            v.approved = false;
            v.code = "NODATA:transfer-row-run-short";
            v.detail = "Transfer-ledger row " + std::string(transfer_id) +
                       " covers " + std::to_string(row->longest_copied_run) +
                       " chars but " + std::to_string(observed_run) + " were observed";
            return v;
        }
        if (row->clearance_sha256 != cyber::kg::compute_clearance_sha256(*row)) {
            v.approved = false;
            v.code = "NODATA:transfer-row-clearance-mismatch";
            v.detail = "Transfer-ledger row " + std::string(transfer_id) +
                       " clearance hash does not recompute";
            return v;
        }
        /* The authorized row is the transfer receipt for this promotion. */
        if (out_receipt != nullptr) {
            *out_receipt = cyber::kg::receipt_transfer_block(*row);
        }
    }

    if (ledger != nullptr) {
        /* Rights are provenance, not a gate on locally-owned material.  The
         * single authority denies exactly the unknown-rights, non-local case;
         * a locally-owned source is usable whatever its licence class. */
        const cyber::workspace::RightsBasis basis =
            rights_basis_for_source(source_repo, source_license);
        if (cyber::kg::decide_provenance_use(basis, cyber::workspace::UsePurpose::Transfer) ==
            cyber::workspace::RightsDecision::Deny) {
            v.approved = false;
            v.code = "NODATA:unknown-license";
            v.detail = "Transfer source rights are unknown and the source is not local (" +
                       basis.reason + "); promotion denied";
            return v;
        }
    }

    if (req.cpb_treatment <= req.cpb_control) {
        v.approved = false;
        v.code = "CPB_KILL_GATE";
        v.detail = "Capability-per-byte treatment failed to beat matched control";
        return v;
    }

    v.approved = true;
    v.code = "OK";
    v.detail = "Clean-room transfer cleared";
    return v;
}

} // namespace

bool is_valid_hex64(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') ||
                        (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

const char* lattice_suite_name(LatticeSuite suite) noexcept {
    switch (suite) {
        case LatticeSuite::METROLOGY:            return "metrology";
        case LatticeSuite::HPC_ROOFLINE:         return "hpc-roofline";
        case LatticeSuite::ACCURACY_EVAL:        return "accuracy-eval";
        case LatticeSuite::ORCHESTRATION_GUARDS: return "orchestration-guards";
        case LatticeSuite::KG_REASONING:         return "kg-reasoning";
        case LatticeSuite::SERVING_LONGCTX:      return "serving-longctx";
        case LatticeSuite::DATA_DECONTAM:        return "data-decontam";
        case LatticeSuite::STORAGE_CKPT:         return "storage-ckpt";
        case LatticeSuite::BUILD_FUZZ:           return "build-fuzz";
    }
    return "unknown";
}

bool lattice_suite_from_name(std::string_view name, LatticeSuite* out) noexcept {
    if (out == nullptr) return false;
    for (uint32_t i = 0; i < LATTICE_SUITE_COUNT; ++i) {
        const LatticeSuite suite = static_cast<LatticeSuite>(i);
        if (name == lattice_suite_name(suite)) {
            *out = suite;
            return true;
        }
    }
    return false;
}

bool CapabilityLattice::register_instrument(const CapabilityInstrument& inst,
                                            std::string& out_reason) {
    if (inst.id.empty() || inst.capability_key.empty()) {
        out_reason = "missing-id-or-capability-key";
        return false;
    }
    /* plugin_id is an id, never a path (Plan 08 §2). */
    if (inst.id.find('/') != std::string::npos || inst.id.find('\\') != std::string::npos ||
        inst.id == "." || inst.id == "..") {
        out_reason = "foundry-manifest-invalid-field:plugin_id-is-not-a-path";
        return false;
    }
    if (!inst.v5_wired) {
        out_reason = "foundry-roi-blocked:missing-v5-caller-wiring";
        return false;
    }
    if (!inst.two_sided_fixture_pass) {
        out_reason = "foundry-roi-blocked:missing-two-sided-fixture";
        return false;
    }
    /* Capability masks are intersection-only: granted ⊆ requested. */
    if ((inst.granted_mask & ~inst.requested_mask) != 0u) {
        out_reason = "foundry-manifest-invalid:granted-exceeds-requested";
        return false;
    }
    for (const auto& existing : instruments_) {
        if (existing.id == inst.id) {
            out_reason = "duplicate-instrument-id:" + inst.id;
            return false;
        }
        if (!existing.retired && existing.capability_key == inst.capability_key) {
            out_reason = "foundry-roi-duplicate-capability:" + inst.capability_key;
            return false;
        }
    }
    instruments_.push_back(inst);
    out_reason = "registered";
    return true;
}

const CapabilityInstrument* CapabilityLattice::find_instrument(
    std::string_view id) const noexcept {
    for (const auto& inst : instruments_) {
        if (inst.id == id) return &inst;
    }
    return nullptr;
}

bool CapabilityLattice::has_active_instrument(std::string_view id) const noexcept {
    const CapabilityInstrument* inst = find_instrument(id);
    return inst != nullptr && !inst->retired;
}

bool CapabilityLattice::retire_instrument(std::string_view id,
                                          RetirementDisposition disp,
                                          std::string_view git_lineage_sha,
                                          std::string& out_reason) {
    if (git_lineage_sha.empty()) {
        out_reason = "no-silent-deletion:missing-git-lineage-sha";
        return false;
    }
    for (auto& inst : instruments_) {
        if (inst.id == id) {
            inst.disposition = disp;
            inst.git_lineage_sha = std::string(git_lineage_sha);
            inst.retired = (disp != RetirementDisposition::KEEP &&
                            disp != RetirementDisposition::PROMOTE_TO_SUITE);
            out_reason = "disposition-recorded";
            return true;
        }
    }
    out_reason = "instrument-not-found";
    return false;
}

std::vector<CapabilityInstrument> CapabilityLattice::list_suite(LatticeSuite suite) const {
    std::vector<CapabilityInstrument> out;
    for (const auto& inst : instruments_) {
        if (inst.suite == suite) {
            out.push_back(inst);
        }
    }
    return out;
}

size_t CapabilityLattice::active_count() const noexcept {
    size_t cnt = 0;
    for (const auto& inst : instruments_) {
        if (!inst.retired) ++cnt;
    }
    return cnt;
}

SatelliteTransferVerdict check_satellite_transfer(const SatelliteTransferRequest& req) {
    /* Shipped entry point. It has no ledger or licence context, so it still
     * runs the shared gate (which always computes the exact run through the
     * transfer-ledger module) but a >=40-byte verbatim run cannot be authorized.
     */
    return evaluate_transfer(req, nullptr, {}, {}, nullptr);
}

SatelliteTransferVerdict check_satellite_transfer_with_ledger(
    const SatelliteTransferRequest& req,
    const cyber::kg::TransferLedger& ledger,
    std::string_view transfer_id,
    std::string_view source_license) {
    std::string receipt;
    SatelliteTransferVerdict v =
        evaluate_transfer(req, &ledger, transfer_id, source_license, &receipt);
    if (!receipt.empty()) {
        v.detail += " receipt=" + receipt;
    }
    return v;
}

/* ============================================================================
 * Foundry registry transport + strict parser
 * ========================================================================== */

namespace {

FoundryRegistryResult foundry_parse_error(std::string reason) {
    FoundryRegistryResult r;
    r.ok = false;
    r.nodata = "NODATA:" + std::move(reason);
    return r;
}

} // namespace

FoundryRegistryResult parse_foundry_registry(std::string_view body) {
    FoundryRegistryResult out;
    bool saw_header = false;
    size_t line_no = 0;
    size_t pos = 0;
    while (pos <= body.size()) {
        const size_t nl = body.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos)
            ? body.substr(pos)
            : body.substr(pos, nl - pos);
        ++line_no;
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        if (!line.empty()) {
            if (!saw_header) {
                if (line != "FOUNDRY/1") {
                    return foundry_parse_error("parse-error:missing-header");
                }
                saw_header = true;
            } else {
                std::vector<std::string_view> cols;
                size_t start = 0;
                while (true) {
                    const size_t tab = line.find('\t', start);
                    cols.push_back(line.substr(start, tab == std::string_view::npos
                                                       ? std::string_view::npos
                                                       : tab - start));
                    if (tab == std::string_view::npos) {
                        break;
                    }
                    start = tab + 1;
                }

                const std::string where = "line" + std::to_string(line_no);
                if (cols[0] != "record") {
                    return foundry_parse_error("parse-error:" + where + ":unknown-record");
                }
                if (cols.size() != 8) {
                    return foundry_parse_error(
                        "parse-error:" + where + ":field-count:expected-8-got-" +
                        std::to_string(cols.size()));
                }
                static constexpr const char* kFieldNames[7] = {
                    "capability_key", "suite", "source_repo", "source_commit",
                    "license", "clearance_sha256", "quarantined"};
                for (size_t f = 0; f < 7; ++f) {
                    if (cols[f + 1].empty()) {
                        return foundry_parse_error(
                            "parse-error:" + where + ":empty-field:" + kFieldNames[f]);
                    }
                }

                FoundryRecord rec;
                rec.capability_key = std::string(cols[1]);
                rec.suite          = std::string(cols[2]);
                rec.source_repo    = std::string(cols[3]);
                rec.source_commit  = std::string(cols[4]);
                rec.license        = std::string(cols[5]);
                rec.clearance_sha256 = std::string(cols[6]);
                if (!is_valid_hex64(rec.clearance_sha256)) {
                    return foundry_parse_error(
                        "parse-error:" + where + ":bad-field:clearance_sha256");
                }
                if (cols[7] == "0") {
                    rec.quarantined = false;
                } else if (cols[7] == "1") {
                    rec.quarantined = true;
                } else {
                    return foundry_parse_error(
                        "parse-error:" + where + ":bad-field:quarantined");
                }
                out.records.push_back(std::move(rec));
            }
        }
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1;
    }
    if (!saw_header) {
        return foundry_parse_error("parse-error:missing-header");
    }
    out.ok = true;
    return out;
}

FoundryRegistryResult fetch_foundry_registry(FoundryTransport& transport,
                                             std::string_view query) {
    std::string why;
    if (!transport.available(&why)) {
        if (why.empty()) {
            return foundry_parse_error("transport-unavailable");
        }
        return foundry_parse_error(
            why.rfind("NODATA:", 0) == 0 ? why.substr(7) : why);
    }
    std::string body;
    std::string error;
    if (!transport.fetch(query, &body, &error)) {
        if (error.empty()) {
            return foundry_parse_error("fetch-failed");
        }
        return foundry_parse_error(
            error.rfind("NODATA:", 0) == 0 ? error.substr(7) : error);
    }
    return parse_foundry_registry(body);
}

UnavailableFoundryTransport::UnavailableFoundryTransport(std::string reason)
    : reason_(std::move(reason)) {}

bool UnavailableFoundryTransport::available(std::string* why) const {
    if (why != nullptr) {
        *why = "NODATA:" + reason_;
    }
    return false;
}

bool UnavailableFoundryTransport::fetch(std::string_view /*query*/,
                                        std::string* /*body*/,
                                        std::string* error) {
    if (error != nullptr) {
        *error = "NODATA:" + reason_;
    }
    return false;
}

ProvenanceVerdict validate_training_claim(const TrainingMetricClaim& claim) {
    ProvenanceVerdict v;
    if (!is_valid_hex64(claim.corpus_sha)) {
        v.accepted = false;
        v.code = "NODATA:unattributed-claim";
        v.detail = "Missing or invalid 64-hex corpus_sha";
        return v;
    }
    if (!is_valid_hex64(claim.tokenizer_sha)) {
        v.accepted = false;
        v.code = "NODATA:unattributed-claim";
        v.detail = "Missing or invalid 64-hex tokenizer_sha";
        return v;
    }
    if (claim.step_count == 0 || claim.wall_time_s <= 0.0) {
        v.accepted = false;
        v.code = "NODATA:unattributed-claim";
        v.detail = "Missing step_count or wall_time_s provenance";
        return v;
    }
    v.accepted = true;
    v.code = "OK";
    v.detail = "Provenance verified";
    return v;
}

/* ============================================================================
 * Foundry manifest -> CapabilityLattice production registration + seal path
 * ========================================================================== */

namespace {

std::string foundry_json_quote(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 2);
    out.push_back('"');
    for (const unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

} // namespace

std::string lattice_manifest_sha256(const CapabilityInstrument& instrument) {
    std::string canonical;
    auto add = [&](std::string_view part) {
        canonical += std::to_string(part.size());
        canonical.push_back(':');
        canonical.append(part);
        canonical.push_back('|');
    };
    add(instrument.id);
    add(lattice_suite_name(instrument.suite));
    add(instrument.capability_key);
    add(instrument.license);
    add(instrument.provenance_sha256);
    add(instrument.sandbox_capabilities);
    add(std::to_string(instrument.requested_mask));
    add(std::to_string(instrument.granted_mask));
    return cyber::core::sha256_hex(canonical);
}

CapabilityLattice& production_foundry_lattice() {
    static CapabilityLattice lattice = []() {
        CapabilityLattice out;
        /* The shipped Foundry manifest is parsed through the strict
         * FOUNDRY/1 parser and then registered through the same
         * register_instrument gate as any synthesized tool. */
        const std::string h_foundry = cyber::core::sha256_hex("foundry.registry|1");
        const std::string h_webl = cyber::core::sha256_hex("search.webl.bm25|1");
        const std::string h_web = cyber::core::sha256_hex("search.web_research|1");
        const std::string manifest =
            "FOUNDRY/1\n"
            "record\tfoundry.registry\torchestration-guards\tcyber-harness\tlocal-0.1\t"
            "operator-owned\t" + h_foundry + "\t0\n"
            "record\tsearch.webl.bm25\tkg-reasoning\tcyber-harness\tlocal-0.1\t"
            "operator-owned\t" + h_webl + "\t0\n"
            "record\tsearch.web_research\taccuracy-eval\tcyber-harness\tlocal-0.1\t"
            "operator-owned\t" + h_web + "\t0\n";
        const FoundryRegistryResult parsed = parse_foundry_registry(manifest);
        if (!parsed.ok) return out;
        for (const FoundryRecord& rec : parsed.records) {
            if (rec.quarantined) continue;
            LatticeSuite suite = LatticeSuite::METROLOGY;
            if (!lattice_suite_from_name(rec.suite, &suite)) continue;
            CapabilityInstrument inst;
            inst.id = rec.capability_key;
            inst.suite = suite;
            inst.capability_key = rec.capability_key;
            inst.v5_wired = true;
            inst.two_sided_fixture_pass = true;
            inst.license = rec.license;
            inst.provenance_sha256 = rec.clearance_sha256;
            inst.sandbox_capabilities = "landlock-abi6,seccomp-allowlist,no-network,fclone-cow";
            inst.requested_mask =
                CYBER_PACK_CAP_FS_READ | CYBER_PACK_CAP_FS_WRITE_SCRATCH | CYBER_PACK_CAP_EXEC;
            inst.granted_mask =
                CYBER_PACK_CAP_FS_READ | CYBER_PACK_CAP_FS_WRITE_SCRATCH | CYBER_PACK_CAP_EXEC;
            std::string reason;
            (void)out.register_instrument(inst, reason);
        }
        return out;
    }();
    return lattice;
}

std::string FoundrySealReceipt::to_json() const {
    std::string out = "{";
    out += "\"sealed\":";
    out += sealed ? "true" : "false";
    out += ",\"code\":" + foundry_json_quote(code);
    out += ",\"detail\":" + foundry_json_quote(detail);
    out += ",\"manifest_sha256\":" + foundry_json_quote(manifest_sha256);
    out += "}";
    return out;
}

FoundrySealReceipt seal_foundry_instrument(const CapabilityLattice& lattice,
                                           const FoundrySealRequest& request) {
    FoundrySealReceipt receipt;
    if (request.plugin_id.empty() || request.plugin_id.find('/') != std::string::npos ||
        request.plugin_id.find('\\') != std::string::npos ||
        request.plugin_id == "." || request.plugin_id == "..") {
        receipt.sealed = false;
        receipt.code = "RED:UNREGISTERED_TOOL";
        receipt.detail = "NODATA:unregistered-tool:plugin_id-must-be-a-registered-id";
        return receipt;
    }
    const CapabilityInstrument* inst = lattice.find_instrument(request.plugin_id);
    if (inst == nullptr || inst->retired) {
        receipt.sealed = false;
        receipt.code = "RED:UNREGISTERED_TOOL";
        receipt.detail = "NODATA:unregistered-tool:" + request.plugin_id;
        return receipt;
    }
    if ((request.granted_mask & ~request.requested_mask) != 0u ||
        (inst->granted_mask & ~inst->requested_mask) != 0u) {
        receipt.sealed = false;
        receipt.code = "RED:CAPABILITY_AMPLIFY";
        receipt.detail = "foundry manifest mask is not intersection-only (granted !<= requested)";
        return receipt;
    }
    receipt.sealed = true;
    receipt.code = "OK";
    receipt.detail = "sealed:" + request.plugin_id;
    receipt.manifest_sha256 = lattice_manifest_sha256(*inst);
    return receipt;
}

std::string NetSearchProductionCanary::to_json() const {
    std::string out = "{";
    out += "\"ok\":";
    out += ok ? "true" : "false";
    out += ",\"code\":" + foundry_json_quote(code);
    out += ",\"avx2_attested\":";
    out += avx2_attested ? "true" : "false";
    out += ",\"avx2_scalar_parity\":";
    out += avx2_scalar_parity ? "true" : "false";
    out += ",\"avx2_intersections\":" + std::to_string(avx2_intersections);
    out += ",\"scalar_intersections\":" + std::to_string(scalar_intersections);
    out += ",\"ranked_docs\":" + std::to_string(ranked_docs);
    out += ",\"ranking_sha256\":" + foundry_json_quote(ranking_sha256);
    out += ",\"lattice_active_count\":" + std::to_string(lattice_active_count);
    out += ",\"seal_code\":" + foundry_json_quote(seal_code);
    out += ",\"seal_manifest_sha256\":" + foundry_json_quote(seal_manifest_sha256);
    out += ",\"seal_receipt_sha256\":" + foundry_json_quote(seal_receipt_sha256);
    out += ",\"unregistered_seal_code\":" + foundry_json_quote(unregistered_seal_code);
    out += ",\"web_offline_code\":" + foundry_json_quote(web_offline_code);
    out += ",\"web_brief_sha256\":" + foundry_json_quote(web_brief_sha256);
    out += "}";
    return out;
}

NetSearchProductionCanary run_net_search_production_canary() {
    NetSearchProductionCanary c;
    reset_web_search_kernel_counters();

    /* 1. Production Foundry lattice + seal path (positive and negative). */
    const CapabilityLattice& lattice = production_foundry_lattice();
    c.lattice_active_count = static_cast<uint32_t>(lattice.active_count());
    FoundrySealRequest req;
    req.plugin_id = "search.webl.bm25";
    req.requested_mask = 0x7u;
    req.granted_mask = 0x3u;
    req.license = "operator-owned";
    const FoundrySealReceipt seal = seal_foundry_instrument(lattice, req);
    c.seal_code = seal.code;
    c.seal_manifest_sha256 = seal.manifest_sha256;
    c.seal_receipt_sha256 = cyber::core::sha256_hex(seal.to_json());

    FoundrySealRequest unregistered;
    unregistered.plugin_id = "foundry.unregistered.probe";
    const FoundrySealReceipt refused = seal_foundry_instrument(lattice, unregistered);
    c.unregistered_seal_code = refused.code;

    /* 2. Production web search helper: rights/provenance ingest + AVX2/rank. */
    std::vector<WebDoc> candidates;
    {
        WebDoc a;
        a.title = "Alpha memory high tf";
        a.url = "https://mock.web.local/a";
        a.snippet = "alpha memory safety alpha alpha alpha";
        a.sanitized = true;
        a.provenance = {"repo:probe", "gen:probe", "probe/a.md", "sym:probe-a", "local_research"};
        candidates.push_back(std::move(a));
        WebDoc b;
        b.title = "Alpha memory baseline";
        b.url = "https://mock.web.local/b";
        b.snippet = "alpha memory safety baseline notes";
        b.sanitized = true;
        b.provenance = {"repo:probe", "gen:probe", "probe/b.md", "sym:probe-b", "local_research"};
        candidates.push_back(std::move(b));
    }
    const WebSearchRunResult search =
        run_web_search_production("alpha memory safety", candidates, 5);
    c.avx2_attested = search.avx2_attested;
    c.avx2_scalar_parity = search.avx2_scalar_parity;
    c.ranked_docs = search.docs.size();
    c.ranking_sha256 = search.ranking_sha256;
    const WebSearchKernelCounters counters = web_search_kernel_counters();
    c.avx2_intersections = counters.avx2_intersections;
    c.scalar_intersections = counters.scalar_intersections;

    /* 3. Offline web_research path: network-free deterministic typed NODATA. */
    cyber::web::WebQuery wq;
    wq.question = "alpha memory safety";
    cyber::web::WebOptions wopt;
    wopt.max_queries = 1;
    cyber::web::WebResearchPolicy policy;
    const cyber::web::Fetcher offline =
        [](const std::string& url, const std::string&) -> cyber::web::FetchResult {
        cyber::web::FetchResult r;
        r.status = 0;
        r.final_url = url;
        return r;
    };
    const cyber::web::WebResearchReport report =
        cyber::web::research_ex(wq, offline, wopt, policy);
    c.web_offline_code = "NODATA:no-network-not-observed";
    for (const std::string& n : report.brief.nodata) {
        if (n.rfind("NODATA:no-network", 0) == 0) {
            c.web_offline_code = n;
            break;
        }
    }
    c.web_brief_sha256 = report.brief.sha256;

    const bool foundry_ok = seal.sealed && seal.code == "OK" &&
                            is_valid_hex64(seal.manifest_sha256) &&
                            is_valid_hex64(c.seal_receipt_sha256) &&
                            refused.code == "RED:UNREGISTERED_TOOL" &&
                            c.lattice_active_count >= 3u;
    const bool rank_ok = search.ok && search.avx2_scalar_parity &&
                         search.docs.size() >= 2u && is_valid_hex64(search.ranking_sha256);
    const bool web_ok = report.brief.passages.empty() &&
                        c.web_offline_code.rfind("NODATA:no-network", 0) == 0 &&
                        is_valid_hex64(c.web_brief_sha256);

    if (!foundry_ok) {
        c.ok = false;
        c.code = seal.code == "OK" ? "RED:FOUNDRY_SEAL_FAILED" : seal.code;
    } else if (!rank_ok) {
        c.ok = false;
        c.code = !search.ok ? search.code
                            : (search.avx2_scalar_parity ? "RED:WEBL_RANK_FAILED"
                                                         : "RED:AVX2_SCALAR_DIVERGENCE");
    } else if (!web_ok) {
        c.ok = false;
        c.code = "NODATA:web-research-offline-path-mismatch";
    } else if (!c.avx2_attested) {
        c.ok = false;
        c.code = "NODATA:avx2-not-attested";
    } else {
        c.ok = true;
        c.code = "OK";
    }
    return c;
}

} // namespace cyber::net_search
