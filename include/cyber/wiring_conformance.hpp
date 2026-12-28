#pragma once

/*
 * Plan 24 (REQ-A24-01/03/11/14/17): deterministic wiring-conformance oracle.
 *
 * The oracle is a source/binary evidence checker, not a symbol-table guess:
 *   - it discovers the shipped entry points (cyber, cyberd, cyber-mcp) and the
 *     capability inventory from src/core/capability.cpp (or accepts an explicit
 *     inventory list);
 *   - it parses capabilities/registry.toml (a strict, small TOML subset);
 *   - it recomputes each registered call_path_hash from normalized source
 *     evidence anchored to the real production call sites/symbols, and when a
 *     binary directory is supplied it also checks the binary carries the
 *     production symbol tokens;
 *   - it binds the whole registry into a deterministic registry_sha256.
 *
 * Every absence is typed. A mismatch is RED:<reason>; missing evidence is
 * NODATA:<reason>. Nothing here fabricates a pass from a name or a test id.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::wiring {

struct RegistryEntry {
    std::string              capability_id;
    std::vector<std::string> entry_points;
    std::string              call_path_hash;
    std::string              production_binary;
    std::string              runtime_probe;
    std::string              telemetry_metric;
    std::string              receipt_id;
    std::vector<std::string> test_ids;
    std::string              status;
    std::string              nodata_reason;
};

struct CapabilityVerdict {
    std::string capability_id;
    std::string verdict;               /* OK | RED:<reason> | NODATA:<reason> */
    std::string declared_hash;
    std::string computed_hash;
    std::string declared_status;
    std::string declared_nodata_reason;
    bool        hash_verified = false;
};

struct RegistryReport {
    bool                             ok = false;
    std::string                      verdict;        /* OK | RED:... | NODATA:... */
    std::string                      registry_path;
    std::string                      registry_sha256; /* sha256 over canonical registry */
    size_t                           entries = 0;
    size_t                           verified_call_paths = 0;
    size_t                           unbound_call_paths = 0;
    std::vector<std::string>         inventory_capabilities;
    std::vector<std::string>         shipped_entry_points;
    std::vector<CapabilityVerdict>   capabilities;
    std::vector<std::string>         findings;       /* RED:/NODATA: entries */
    std::vector<std::string>         nodata;         /* honest unbound entries */
    std::string                      json;
};

struct OracleOptions {
    std::string              repo_root = ".";
    std::string              registry_path;  /* empty => <repo_root>/capabilities/registry.toml */
    std::string              binary_dir;     /* empty => source evidence only */
    std::vector<std::string> inventory;      /* empty => parse capability.cpp */
};

struct CallPathEvidence {
    std::string              verdict;  /* OK | RED:<reason> | NODATA:<reason> */
    std::string              hash;     /* sha256:... when verdict == OK */
    std::vector<std::string> anchors;  /* "file:symbol" evidence actually matched */
};

const std::vector<std::string>& shipped_entry_points();

std::vector<RegistryEntry> parse_registry_toml(std::string_view text,
                                               std::vector<std::string>* errors = nullptr);
std::string canonical_registry_json(const std::vector<RegistryEntry>& entries);
std::string registry_sha256(const std::vector<RegistryEntry>& entries);

std::vector<std::string> discover_capability_inventory(const std::string& repo_root,
                                                       std::vector<std::string>* nodata = nullptr);

CallPathEvidence compute_call_path(const RegistryEntry& entry,
                                   const OracleOptions& options);

RegistryReport verify_registry(const OracleOptions& options);
std::string report_to_json(const RegistryReport& report);
std::string render_registry_report_text(const RegistryReport& report);

/* ------------------------------------------------------------------------
 * Plan 24 §7 / REQ-A24-10 / CW_A24_NON_CPP_CS_CONTROL_PLANE:
 * deterministic language-boundary and runtime-module allowlist check.
 *
 * Scope (narrowed per audit P1 row 104):
 *   - the product control plane is C/C++ and C# only: source files under
 *     src/, include/ and gui/ (build artefact dirs skipped). A foreign
 *     runtime source (Python/Node/Java/shell/...) there is RED;
 *   - scripts/ (all files) (and test-helper dirs) are classified as external
 *     verification tools, not control-plane runtime, and never fail the check;
 *   - the shipped ELF binaries (cyber, cyberd, cyber-mcp) and their linked
 *     local library are parsed read-only at bounded offsets for DT_NEEDED
 *     entries; every module must match the explicit system-library allowlist
 *     (or the allowed C#/.NET runtime patterns) and must not match a foreign
 *     runtime pattern. An unlisted or disallowed module is RED;
 *   - absent binaries are a typed NODATA:..., never a pass;
 *   - the report carries a deterministic content_sha256 and allowlist_sha256
 *     and its JSON never echoes secrets or file contents.
 * ---------------------------------------------------------------------- */

struct LanguageModuleRecord {
    std::string binary;
    std::string module;    /* basename of the linked/injected module */
    std::string language;  /* c++, c#, system-lib, python, node, java, ... */
    std::string origin;    /* elf-dt-needed | injected */
    std::string verdict;   /* ALLOWED | RED:<reason> */
};

struct LanguageBoundaryOptions {
    std::string              repo_root = ".";
    std::string              binary_dir;       /* empty => binaries absent NODATA */
    std::vector<std::string> injected_modules; /* cut-wire/test seam */
    std::vector<std::string> allowlist;        /* empty => builtin allowlist */
    size_t                   max_control_plane_files = 200000;
};

struct LanguageBoundaryReport {
    bool                           ok = false;
    std::string                    verdict; /* OK | RED:... | NODATA:... */
    std::string                    repo_root;
    std::string                    binary_dir;
    std::string                    content_sha256;
    std::string                    allowlist_sha256;
    size_t                         control_plane_files = 0;
    size_t                         external_tool_files = 0;
    size_t                         scanned_binaries = 0;
    std::vector<std::string>       allowlist;
    std::vector<std::string>       control_plane_languages; /* "rel:lang" */
    std::vector<std::string>       disallowed_sources;      /* relative paths */
    std::vector<std::string>       external_tools;          /* scripts/ (all files) etc. */
    std::vector<std::string>       binaries_scanned;
    std::vector<std::string>       binaries_absent;
    std::vector<std::string>       disallowed_modules;
    std::vector<LanguageModuleRecord> modules;
    std::vector<std::string>       findings; /* RED:/NODATA: entries */
    std::vector<std::string>       nodata;   /* honest NODATA entries */
    std::string                    json;
};

const std::vector<std::string>& language_boundary_binaries();
const std::vector<std::string>& builtin_library_allowlist();

/* "c++", "c", "c#", "data", or a foreign runtime language name ("python",
 * "javascript", ...). Classification is by basename extension. */
std::string classify_boundary_language(std::string_view relative_path);

/* True iff module (basename) is allowlisted (exact or prefix ending in '*')
 * and does not match a disallowed runtime pattern. */
bool is_allowed_boundary_library(std::string_view module,
                                 const std::vector<std::string>& allowlist = {});

/* Read-only ELF DT_NEEDED extraction with bounded offsets. Returns basenames
 * in binary order; on failure returns empty and sets *error if non-null. */
std::vector<std::string> extract_elf_dt_needed(const std::string& binary_path,
                                               std::string* error = nullptr);

LanguageBoundaryReport check_language_boundary(const LanguageBoundaryOptions& options);
std::string report_to_json(const LanguageBoundaryReport& report);
std::string render_language_boundary_text(const LanguageBoundaryReport& report);

} // namespace cyber::wiring
