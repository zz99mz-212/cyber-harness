#pragma once

/*
 * Plan 19 §2.4 / §6.5 / §9 REQ-A19-06, CW_A19_RIGHTS_NODATA_EXPORT
 * (alias of canonical CW_M_RIGHTS_OR_EGRESS_LEAK).
 *
 * Export-purpose rights guard
 * ---------------------------
 * The workspace rights authority (`cyber/workspace.hpp`,
 * `cyber::kg::decide_provenance_use`) answers per purpose for material that is
 * present on this machine: a locally-owned repository is usable for every
 * purpose - including Export and Pack - by the operator's decision, and only
 * unknown rights that are not local are denied.  That is the *use* policy.
 *
 * This module is the stricter *export* gate that Plan 19 §2.4/§6.5 require on
 * top of it: material whose rights are unknown (`UnknownQuarantine`), absent
 * (`NoLicense`), proprietary, or copyleft-into-a-non-copyleft destination is
 * refused for Export, Pack and Train no matter who owns it.  Ownership is
 * never an override here; a caller flag, a symbol name or a commit message
 * never promotes a class (AGENTS.md law 6).
 *
 *   class                 Export/Pack/Train
 *   --------------------- ---------------------------------------------------
 *   OperatorOwned         ADMIT (only when no stronger licence text applies)
 *   OwnerAuthorized       ADMIT for Pack/Train; Export needs a grant_id
 *   Permissive            ADMIT for Pack/Train; Export needs attribution
 *   PublicDomain          ADMIT
 *   CopyleftGpl           ADMIT only into a CopyleftGpl destination
 *   Proprietary           RED:rights-proprietary (NODATA when nothing claims)
 *   NoLicense             NODATA:no-rights-basis (RED when claimed)
 *   UnknownQuarantine     NODATA:rights-unknown-quarantine (RED when claimed)
 *
 * A licence label can only make the class stricter, never looser:
 * "AGPL-3.0-only" on a `Permissive` row is copyleft, "proprietary" is
 * proprietary, and a permissive label never upgrades quarantine.
 *
 * Provenance and secrets are part of the gate, not decoration
 * ----------------------------------------------------------
 * `decide_export` additionally refuses a non-zero secret-finding count
 * (`RED:secret-material-present`) and requires a 64-hex content digest plus a
 * 64-hex provenance digest (`NODATA:provenance-missing`,
 * `RED:provenance-not-sha256`).  Findings are counts and hashes only: no
 * secret value is ever an input or an output of this module.
 *
 * `assemble_export_manifest` is the byte-level proof: only admitted material
 * is listed, every refusal is recorded by material id and typed state, the
 * entries are sorted by material id (deterministic under any input order), and
 * the manifest is sealed with SHA-256 over its canonical payload.  The
 * manifest never carries source text - identity, rights, licence and digests
 * only - so it is safe to attach to a receipt.
 */

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::export_rights {

/* ------------------------------------------------------------- vocabulary */

/* Ordered from least to most restrictive for the licence-escalation rule. */
enum class MaterialRights : std::uint8_t {
    OperatorOwned    = 0,
    OwnerAuthorized  = 1,
    Permissive       = 2,
    PublicDomain     = 3,
    CopyleftGpl      = 4,
    Proprietary      = 5,
    NoLicense        = 6,
    UnknownQuarantine = 7,
};

inline constexpr std::array<const char*, 8> kMaterialRightsNames{
    "OperatorOwned", "OwnerAuthorized", "Permissive",     "PublicDomain",
    "CopyleftGpl",   "Proprietary",     "NoLicense",      "UnknownQuarantine",
};

inline const char* material_rights_name(MaterialRights rights) noexcept {
    const auto i = static_cast<std::size_t>(rights);
    return i < kMaterialRightsNames.size() ? kMaterialRightsNames[i] : "UnknownQuarantine";
}

/* ASCII lower-case; the module never allocates a locale-aware string. */
inline std::string ascii_lower(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char c : text) {
        out.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
    }
    return out;
}

/* Lossless-enough parsing of a class label.  Everything unrecognised -
 * including an empty string - is UnknownQuarantine (default deny). */
inline MaterialRights parse_material_rights(std::string_view name) noexcept {
    std::string compact;
    compact.reserve(name.size());
    for (const char c : ascii_lower(name)) {
        const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (alnum) compact.push_back(c);
    }
    if (compact.empty()) return MaterialRights::UnknownQuarantine;
    auto has = [&compact](std::string_view needle) {
        return compact.find(needle) != std::string::npos;
    };
    if (has("unknown") || has("quarantine")) return MaterialRights::UnknownQuarantine;
    if (has("nolicense") || compact == "none") return MaterialRights::NoLicense;
    if (has("proprietary") || has("commercial") || has("allrightsreserved")) {
        return MaterialRights::Proprietary;
    }
    if (has("agpl") || has("lgpl") || has("gpl") || has("copyleft")) {
        return MaterialRights::CopyleftGpl;
    }
    if (has("publicdomain") || has("cc0") || has("unlicense")) {
        return MaterialRights::PublicDomain;
    }
    if (has("permissive") || has("mit") || has("apache") || has("bsd") || has("isc")) {
        return MaterialRights::Permissive;
    }
    if (has("ownerauthorized")) return MaterialRights::OwnerAuthorized;
    if (has("operatorowned") || compact == "operator") return MaterialRights::OperatorOwned;
    return MaterialRights::UnknownQuarantine;
}

/* The strongest obligation a licence label names, combined with `current` by
 * taking the more restrictive of the two.  Detection is textual and
 * conservative: it can only escalate, never promote.  A permissive label on a
 * quarantine row leaves it quarantine; "AGPL-3.0-only" turns a permissive row
 * into copyleft. */
inline MaterialRights licence_obligation(std::string_view licence,
                                         MaterialRights current) noexcept {
    MaterialRights detected = current;
    const std::string l = ascii_lower(licence);
    auto has = [&l](std::string_view needle) {
        return l.find(needle) != std::string::npos;
    };
    if (has("agpl") || has("gpl") || has("copyleft") || has("lgpl")) {
        detected = std::max(detected, MaterialRights::CopyleftGpl);
    }
    if (has("proprietary") || has("all rights reserved") || has("commercial") ||
        has("closed-source") || has("closed source")) {
        detected = std::max(detected, MaterialRights::Proprietary);
    }
    if (has("no-license") || has("no license") || has("unlicensed")) {
        detected = std::max(detected, MaterialRights::NoLicense);
    }
    if (has("unknown") || has("quarantine")) {
        detected = std::max(detected, MaterialRights::UnknownQuarantine);
    }
    return detected;
}

enum class ExportPurpose : std::uint8_t { Export = 0, Pack = 1, Train = 2 };

inline const char* export_purpose_name(ExportPurpose purpose) noexcept {
    switch (purpose) {
        case ExportPurpose::Export: return "Export";
        case ExportPurpose::Pack:   return "Pack";
        case ExportPurpose::Train:  return "Train";
    }
    return "Export";
}

/* Rights of the destination of the export.  A copyleft obligation is only
 * satisfiable by a copyleft destination; everything else is Closed. */
enum class DestinationRights : std::uint8_t { Closed = 0, CopyleftGpl = 1 };

inline const char* destination_rights_name(DestinationRights rights) noexcept {
    return rights == DestinationRights::CopyleftGpl ? "CopyleftGpl" : "Closed";
}

/* --------------------------------------------------------------- evidence */

/* Everything the gate is allowed to know.  Hashes and counts only: no source
 * text and no secret value is ever carried here. */
struct ExportEvidence {
    std::string    repo_uid;
    std::string    material_id;      /* stable row id inside the repo */
    MaterialRights rights = MaterialRights::UnknownQuarantine;
    std::string    licence;          /* SPDX id or a short measured label */
    bool           operator_owned = false;   /* provenance text; never an override */
    bool           owner_grant = false;      /* signed grant / transfer row id */
    bool           attribution_present = false;
    std::string    content_sha256;    /* 64-hex digest of the exported bytes */
    std::string    provenance_sha256; /* 64-hex digest of the source evidence */
    std::uint64_t  secret_findings = 0; /* span-only findings from secret_scan */
    bool           export_eligible_claim = false; /* producer claim, re-derived */
};

inline bool is_sha256_hex(std::string_view hex) noexcept {
    if (hex.size() != 64) return false;
    for (const char c : hex) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

struct ExportVerdict {
    bool        allowed = false;
    /* "ADMIT:<reason>" | "NODATA:<reason>" | "RED:<reason>" */
    std::string state = "NODATA:not-run";
    std::string rights_class; /* effective class after licence escalation */
    bool red() const noexcept { return state.rfind("RED:", 0) == 0; }
    bool nodata() const noexcept { return state.rfind("NODATA:", 0) == 0; }
};

/* The rights leg alone: no provenance, no secret evidence.  Used by consumers
 * (the legacy concept fold) that hold rights facts but not byte digests. */
inline ExportVerdict decide_export_rights(
    const ExportEvidence& evidence,
    ExportPurpose purpose = ExportPurpose::Export,
    DestinationRights destination = DestinationRights::Closed) {
    ExportVerdict v;
    const MaterialRights eff = licence_obligation(evidence.licence, evidence.rights);
    v.rights_class = material_rights_name(eff);
    const bool claim = evidence.export_eligible_claim;
    auto refuse = [&v, claim](std::string reason) {
        v.allowed = false;
        v.state = (claim ? "RED:" : "NODATA:") + std::move(reason);
        return v;
    };
    switch (eff) {
        case MaterialRights::UnknownQuarantine:
            return refuse("rights-unknown-quarantine");
        case MaterialRights::NoLicense:
            return refuse("no-rights-basis");
        case MaterialRights::Proprietary:
            return refuse("rights-proprietary");
        case MaterialRights::CopyleftGpl:
            if (destination != DestinationRights::CopyleftGpl) {
                return refuse("rights-copyleft-into-non-gpl-target");
            }
            break;
        case MaterialRights::OwnerAuthorized:
            if (purpose == ExportPurpose::Export && !evidence.owner_grant) {
                return refuse("grant-missing");
            }
            break;
        case MaterialRights::Permissive:
            if (purpose == ExportPurpose::Export && !evidence.attribution_present) {
                return refuse("attribution-missing");
            }
            break;
        case MaterialRights::PublicDomain:
        case MaterialRights::OperatorOwned:
            break;
    }
    v.allowed = true;
    v.state = std::string("ADMIT:") + material_rights_name(eff);
    if (eff == MaterialRights::CopyleftGpl) v.state += ":copyleft-target";
    return v;
}

/* The full gate: rights, then secret evidence, then provenance binding. */
inline ExportVerdict decide_export(
    const ExportEvidence& evidence,
    ExportPurpose purpose = ExportPurpose::Export,
    DestinationRights destination = DestinationRights::Closed) {
    ExportVerdict v = decide_export_rights(evidence, purpose, destination);
    if (!v.allowed) return v;
    if (evidence.secret_findings != 0) {
        v.allowed = false;
        v.state = "RED:secret-material-present:" + std::to_string(evidence.secret_findings);
        return v;
    }
    if (evidence.content_sha256.empty() || evidence.provenance_sha256.empty()) {
        v.allowed = false;
        v.state = "NODATA:provenance-missing";
        return v;
    }
    if (!is_sha256_hex(evidence.content_sha256)) {
        v.allowed = false;
        v.state = "RED:content-sha-not-sha256";
        return v;
    }
    if (!is_sha256_hex(evidence.provenance_sha256)) {
        v.allowed = false;
        v.state = "RED:provenance-not-sha256";
        return v;
    }
    return v;
}

/* --------------------------------------------------------------- manifest */

struct ExportManifestEntry {
    std::string material_id;
    std::string repo_uid;
    std::string rights_class;
    std::string licence;
    std::string content_sha256;
    std::string provenance_sha256;
    std::string state; /* ADMIT:... */
};

struct ExportRefusal {
    std::string material_id;
    std::string state; /* RED:... | NODATA:... */
};

struct ExportManifest {
    /* "PASS:export-manifest" | "RED:export-refused" | "NODATA:no-admissible-material" */
    std::string state = "NODATA:not-run";
    std::vector<ExportManifestEntry> entries;  /* sorted by material_id */
    std::vector<ExportRefusal>      refusals;  /* sorted by material_id */
    std::uint64_t admitted = 0;
    std::uint64_t refused_rights = 0;
    std::uint64_t refused_secret = 0;
    std::uint64_t refused_provenance = 0;
    std::string manifest_json;
    std::string manifest_sha256;
    bool ok() const noexcept { return state.rfind("PASS:", 0) == 0; }
};

namespace detail {

inline std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const char c : text) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    static const char* kHex = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(static_cast<unsigned char>(c) >> 4) & 0xF]);
                    out.push_back(kHex[static_cast<unsigned char>(c) & 0xF]);
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

inline std::string q(std::string_view text) { return "\"" + json_escape(text) + "\""; }

} // namespace detail

/* Assembles the sealed manifest.  Inputs are copied, sorted by material id and
 * judged one by one; the manifest is a pure function of the input set (order
 * cannot change a byte).  Refusals carry the typed state, never a payload. */
inline ExportManifest assemble_export_manifest(
    std::span<const ExportEvidence> evidence,
    ExportPurpose purpose = ExportPurpose::Export,
    DestinationRights destination = DestinationRights::Closed) {
    ExportManifest out;
    std::vector<ExportEvidence> rows(evidence.begin(), evidence.end());
    std::sort(rows.begin(), rows.end(), [](const ExportEvidence& a, const ExportEvidence& b) {
        if (a.material_id != b.material_id) return a.material_id < b.material_id;
        return a.repo_uid < b.repo_uid;
    });
    bool any_red = false;
    for (const ExportEvidence& e : rows) {
        const ExportVerdict v = decide_export(e, purpose, destination);
        if (v.allowed) {
            ExportManifestEntry entry;
            entry.material_id = e.material_id;
            entry.repo_uid = e.repo_uid;
            entry.rights_class = v.rights_class;
            entry.licence = e.licence;
            entry.content_sha256 = e.content_sha256;
            entry.provenance_sha256 = e.provenance_sha256;
            entry.state = v.state;
            out.entries.push_back(std::move(entry));
            ++out.admitted;
            continue;
        }
        any_red = any_red || v.red();
        if (v.state.rfind("RED:secret-", 0) == 0) {
            ++out.refused_secret;
        } else if (v.state.find("provenance") != std::string::npos ||
                   v.state.find("content-sha") != std::string::npos) {
            ++out.refused_provenance;
        } else {
            ++out.refused_rights;
        }
        out.refusals.push_back(ExportRefusal{e.material_id, v.state});
    }

    std::string payload = "{\"schema\":\"cyber.export_rights_manifest.v1\",\"purpose\":";
    payload += detail::q(export_purpose_name(purpose));
    payload += ",\"destination\":";
    payload += detail::q(destination_rights_name(destination));
    payload += ",\"entries\":[";
    for (std::size_t i = 0; i < out.entries.size(); ++i) {
        const ExportManifestEntry& e = out.entries[i];
        if (i != 0) payload += ',';
        payload += "{\"material_id\":" + detail::q(e.material_id);
        payload += ",\"repo_uid\":" + detail::q(e.repo_uid);
        payload += ",\"rights\":" + detail::q(e.rights_class);
        payload += ",\"licence\":" + detail::q(e.licence);
        payload += ",\"content_sha256\":" + detail::q(e.content_sha256);
        payload += ",\"provenance_sha256\":" + detail::q(e.provenance_sha256);
        payload += ",\"state\":" + detail::q(e.state);
        payload += '}';
    }
    payload += "],\"refusals\":[";
    for (std::size_t i = 0; i < out.refusals.size(); ++i) {
        const ExportRefusal& r = out.refusals[i];
        if (i != 0) payload += ',';
        payload += "{\"material_id\":" + detail::q(r.material_id);
        payload += ",\"state\":" + detail::q(r.state);
        payload += '}';
    }
    payload += "],\"counts\":{\"admitted\":" + std::to_string(out.admitted);
    payload += ",\"refused_rights\":" + std::to_string(out.refused_rights);
    payload += ",\"refused_secret\":" + std::to_string(out.refused_secret);
    payload += ",\"refused_provenance\":" + std::to_string(out.refused_provenance);
    payload += "}}";

    out.manifest_sha256 = core::sha256_hex(payload);
    out.manifest_json = payload;
    out.manifest_json.insert(out.manifest_json.size() - 1,
                             ",\"manifest_sha256\":" + detail::q(out.manifest_sha256));
    out.state = any_red ? "RED:export-refused"
                        : (out.admitted == 0 ? "NODATA:no-admissible-material"
                                             : "PASS:export-manifest");
    return out;
}

/* Re-derives the seal from the manifest bytes.  False for a truncated,
 * reordered or edited document (the seal covers every other byte). */
inline bool verify_export_manifest(std::string_view manifest_json) {
    const std::string_view marker = ",\"manifest_sha256\":\"";
    if (manifest_json.size() < marker.size() + 66) return false;
    if (manifest_json.back() != '}') return false;
    const std::size_t at = manifest_json.rfind(marker);
    if (at == std::string_view::npos) return false;
    const std::size_t sha_at = at + marker.size();
    if (sha_at + 64 + 1 != manifest_json.size() - 1) return false; /* 64 hex + quote + } */
    const std::string_view claimed = manifest_json.substr(sha_at, 64);
    if (!is_sha256_hex(claimed)) return false;
    const std::string payload = std::string(manifest_json.substr(0, at)) + "}";
    if (payload.rfind("{\"schema\":\"cyber.export_rights_manifest.v1\"", 0) != 0) return false;
    return core::sha256_hex(payload) == claimed;
}

} // namespace cyber::export_rights
