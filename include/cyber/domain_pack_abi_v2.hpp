#pragma once

/*
 * CYBER_DOMAIN_PACK_ABI_V2 - the versioned C ABI for declarative project
 * domain packs (Plan 31 §10.2 and Appendix G.1).
 *
 * V2 closes the six extensibility gaps of CYBER_DOMAIN_PACK_ABI_V1 while
 * staying backward-detectable:
 *
 *   1. stages_json          - ordered multi-stage polyglot build/test/oracle DAG
 *   2. CopyleftGpl rights   - GPL source can never egress into a non-GPL target
 *   3. isolation_flags      - declarative safety/isolation bitmask
 *   4. excluded_globs_csv   - vendor/venv/node_modules/.opencode/state/cwm/...
 *   5. allowed_toolchain_roots - read-only Landlock allowlist outside worktree
 *   6. workspace-root hygiene  - DENY_PARENT_DIR_WRITES stray-write guard
 *
 * The C struct is the on-wire ABI; the loader
 * (src/core/domain_pack_loader_v2.cpp) refuses a manifest whose abi_version or
 * struct_size does not match this header exactly.  Field additions require a
 * new ABI revision, never a silent reserved-bit reuse.
 */

#include "cyber/domain_pack_abi.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

extern "C" {

/* ABI revision stamped into CyberPackManifestV2::abi_version. */
static constexpr uint32_t CYBER_DOMAIN_PACK_ABI_V2 = 2u;

/*
 * Rights policy of a pack.  The ordering is meaningful: QUARANTINE is the
 * zero/default-deny value, COPYLEFT_GPL is the strongest obligation.
 */
typedef enum CyberPackRightsPolicyV2 : uint32_t {
    CYBER_RIGHTS_QUARANTINE     = 0u, /* Default-deny: never exported or trained on */
    CYBER_RIGHTS_OPERATOR_OWNED = 1u, /* Operator holds all rights */
    CYBER_RIGHTS_PERMISSIVE_OSS = 2u, /* MIT / Apache-2.0 / BSD */
    CYBER_RIGHTS_COPYLEFT_GPL   = 3u, /* GPL-2.0 / GPL-3.0: never copy into non-GPL */
} CyberPackRightsPolicyV2;

/* Declarative safety/isolation bitmask.  Unknown bits fail closed. */
typedef enum CyberPackIsolationFlagsV2 : uint32_t {
    CYBER_ISO_NONE                     = 0u,
    CYBER_ISO_REQUIRE_OFFLINE_FIXTURE  = 1u << 0, /* Offline fixture-only execution */
    CYBER_ISO_DENY_HOST_BLOCKDEV_WRITE = 1u << 1, /* Forbid raw host block-device writes */
    CYBER_ISO_DENY_LIVE_NET_ACTUATION  = 1u << 2, /* Forbid live external network actuation */
    CYBER_ISO_REQUIRE_HUMAN_CONSENT    = 1u << 3, /* Requires expiring signed consent grant */
    CYBER_ISO_NO_HOST_INSMOD           = 1u << 4, /* Forbid loading kernel modules on host */
    CYBER_ISO_ENFORCE_SECRET_PREFLIGHT = 1u << 5, /* Mandatory shape-only secret scan */
    CYBER_ISO_DENY_PARENT_DIR_WRITES   = 1u << 6, /* Block stray writes outside worktree */
} CyberPackIsolationFlagsV2;

/*
 * The V2 manifest.  All string fields are NUL-terminated UTF-8 owned by the
 * pack; the loader copies or references them only while the pack is loaded.
 *
 * struct_size must equal sizeof(CyberPackManifestV2) exactly: a one-bit
 * mismatch is a different ABI and is refused, never reinterpreted.
 */
typedef struct CyberPackManifestV2 {
    uint32_t    abi_version;             /* Must equal CYBER_DOMAIN_PACK_ABI_V2 */
    uint32_t    struct_size;             /* Must equal sizeof(CyberPackManifestV2) */
    const char* pack_id;                 /* e.g. "P01:native.cpp23.cmake_make" */
    const char* language_set;            /* CSV: "cpp,csharp,rust,ts,python,go,fortran" */
    const char* stages_json;             /* Ordered stage DAG JSON array */
    const char* excluded_globs_csv;      /* Comma-separated exclusion globs (vendor, venv, ...) */
    const char* allowed_toolchain_roots; /* CSV read-only roots, e.g. "/lib/modules" */
    uint32_t    rights_policy;           /* CyberPackRightsPolicyV2 */
    uint32_t    isolation_flags;         /* Bitmask of CyberPackIsolationFlagsV2 */
    uint64_t    max_rss_bytes;           /* tess-governor + RLIMIT_AS ceiling */
    uint32_t    max_worktrees;           /* Concurrent U01 worktree cap */
    uint32_t    reserved_pad;            /* Must be zero in ABI revision 2 */
} CyberPackManifestV2;

/* Required exported symbol of a dynamic V2 domain pack. */
typedef const CyberPackManifestV2* (*CyberPackManifestV2Fn)(void);

} /* extern "C" */

/* The 64-bit ABI layout is load-bearing: a field insertion or reorder must be a
 * new ABI revision, never a silent reinterpretation of struct_size. */
static_assert(sizeof(void*) != 8 || sizeof(CyberPackManifestV2) == 72,
              "CYBER_DOMAIN_PACK_ABI_V2 layout drift on a 64-bit target");

namespace cyber::domain::v2 {

/* Every bit defined by ABI revision 2.  A manifest carrying any other bit is
 * a newer ABI the loader does not understand and is refused. */
inline constexpr std::uint32_t kAllIsolationFlags =
    CYBER_ISO_REQUIRE_OFFLINE_FIXTURE | CYBER_ISO_DENY_HOST_BLOCKDEV_WRITE |
    CYBER_ISO_DENY_LIVE_NET_ACTUATION | CYBER_ISO_REQUIRE_HUMAN_CONSENT |
    CYBER_ISO_NO_HOST_INSMOD | CYBER_ISO_ENFORCE_SECRET_PREFLIGHT |
    CYBER_ISO_DENY_PARENT_DIR_WRITES;

/* Resource bounds of the loader itself (not of a pack's workload). */
inline constexpr std::size_t   kMaxCatalogBytes   = 4u << 20;  /* 4 MiB catalog */
inline constexpr std::size_t   kMaxStageCount     = 64;
inline constexpr std::uint64_t kMaxManifestRss    = 8ull << 30; /* 8 GiB host cap */
inline constexpr std::uint32_t kMaxWorktrees      = 64;
inline constexpr std::uintmax_t kMaxReadBytes     = 1u << 20;  /* 1 MiB confined read */

/*
 * ABI revision detected from the first field shared by every manifest
 * revision.  Unknown is a refusal, never a guess at the newest layout: a
 * loader dispatches to the exact revision it detected or refuses.
 */
enum class PackAbiRevision : std::uint32_t {
    Unknown = 0,
    V1      = 1,
    V2      = 2,
};

PackAbiRevision detect_pack_abi(std::uint32_t abi_version) noexcept;
const char*     pack_abi_revision_name(PackAbiRevision revision) noexcept;

/* One ordered stage of the pack's build/test/oracle DAG. */
struct PackStageV2 {
    std::string              name;
    std::vector<std::string> argv;
    std::vector<std::string> on_ext;      /* Applicable file extensions, if any */
    std::string              when_present; /* Guard file, empty when unconditional */
    bool                     optional_nodata{false};
};

/*
 * Owning C++ form of CyberPackManifestV2 plus the parsed stage DAG.  The
 * strings are stable for the lifetime of the object, so manifest() returns a C
 * view that stays valid until the object is modified or destroyed.
 */
struct DomainPackV2 {
    std::string              pack_id;
    std::string              language_set;              /* CSV */
    std::string              stages_json;               /* Canonical JSON of stages */
    std::string              excluded_globs_csv;
    std::string              allowed_toolchain_roots_csv;
    /* Workspace repository roots this pack serves (REQ-31-60), as globs over
     * workspace-relative repo names ("cyber-harness", "Tessera-*",
     * "ShopFront-Local-Suite/<repo>").  Loader metadata only: it is NOT part of
     * the C ABI manifest (CyberPackManifestV2), whose layout is frozen per
     * revision. */
    std::vector<std::string> repo_globs;
    CyberPackRightsPolicyV2  rights_policy{CYBER_RIGHTS_QUARANTINE};
    std::uint32_t            isolation_flags{CYBER_ISO_NONE};
    std::uint64_t            max_rss_bytes{0};
    std::uint32_t            max_worktrees{0};
    std::vector<PackStageV2> stages;

    /* A C ABI view over this object.  Valid only while *this is alive and
     * unmodified. */
    CyberPackManifestV2 manifest() const noexcept;
};

/* The parsed catalog (config/domain_packs/catalog.v2.json). */
struct CatalogV2 {
    std::string              schema_version;
    std::uint32_t            abi_version{0};
    std::vector<std::string> default_excluded_globs;
    std::vector<DomainPackV2> packs;
};

/* Typed load outcome.  `error` is empty on success and a machine-readable
 * reason otherwise (see the loader's header comment for the reason set). */
struct LoadCatalogResult {
    bool       ok{false};
    CatalogV2  catalog;
    std::string error;
};

/* Rights policy helpers.  An unparsable name is never an implicit grant. */
const char*          rights_policy_name(CyberPackRightsPolicyV2 policy) noexcept;
bool                 parse_rights_policy(std::string_view name,
                                         CyberPackRightsPolicyV2* out) noexcept;

/*
 * Copy/egress gate between two packs.  A QUARANTINE source never egresses; a
 * COPYLEFT_GPL source may only land in a COPYLEFT_GPL target.  Permissively
 * licensed and operator-owned sources may land anywhere.
 */
bool        may_copy_source(CyberPackRightsPolicyV2 from,
                            CyberPackRightsPolicyV2 to) noexcept;

/* Empty when the copy is allowed, else a typed refusal token such as
 * "DOMAIN_PACK_COPYLEFT_GPL_EGRESS:COPYLEFT_GPL->OPERATOR_OWNED". */
std::string copy_refusal_reason(CyberPackRightsPolicyV2 from,
                                CyberPackRightsPolicyV2 to);

/*
 * Rights gate for one source -> target transfer.  A refusal carries a
 * "RED:<kebab-case>" reason and an EMPTY stage list, so a caller that executes
 * `stages` performs exactly zero work on a rights violation.  An allowance
 * lists the target's stage names in manifest order.
 */
struct TransferAuthorization {
    bool                     allowed{false};
    std::string              reason;
    std::vector<std::string> stages;
};

TransferAuthorization authorize_transfer(const DomainPackV2& source,
                                         const DomainPackV2& target);

/* Isolation flag helpers. */
const char* isolation_flag_name(std::uint32_t flag) noexcept;
bool        parse_isolation_flags(const std::vector<std::string>& names,
                                  std::uint32_t* out_flags, std::string* err);

/* Validate a C manifest: ABI version/size, required fields, rights policy,
 * isolation bits, resource bounds, toolchain roots and mandatory exclusion
 * globs.  No dlopen and no filesystem access. */
bool validate_manifest_v2(const CyberPackManifestV2& manifest, std::string* err);

/* Parse catalog JSON text into an owning catalog and validate every pack. */
bool parse_catalog_json(std::string_view text, CatalogV2* out, std::string* err);

/* Read and parse a catalog file (bounded by kMaxCatalogBytes). */
LoadCatalogResult load_catalog_v2(const std::filesystem::path& catalog_path);

/*
 * Workspace repository coverage (Plan 31 REQ-31-60): every discovered
 * workspace repository must be served by at least one canonical pack.  Each
 * pack declares `repo_globs` over workspace-relative repository roots; a repo
 * matches when any glob of any pack matches it.
 *
 * A repo matched by no pack is listed in `uncovered` - it is never counted as
 * covered by default.  A repo matched by more than one pack is listed in
 * `multi_covered` (legal, but reported so an overlap is never silent).
 */
struct RepoPackCount {
    std::string   pack_id;
    std::uint32_t repos{0};
};

struct RepoCoverage {
    std::uint32_t            repos_total{0};
    std::uint32_t            repos_covered{0};
    std::vector<std::string> uncovered;      /* Sorted; no pack serves it */
    std::vector<std::string> multi_covered;  /* Sorted; >1 pack serves it */
    std::vector<RepoPackCount> per_pack;
    bool full() const noexcept { return repos_total != 0 && uncovered.empty(); }
    /* Machine-readable artifact: counts, full, uncovered, multi_covered, per pack. */
    std::string to_json() const;
};

RepoCoverage compute_repo_coverage(const CatalogV2& catalog,
                                   const std::vector<std::string>& repos);

/* Glob helpers over a CSV exclusion list. */
bool path_is_excluded(const DomainPackV2& pack, std::string_view rel_path) noexcept;
bool excluded_globs_cover(std::string_view globs_csv,
                          std::string_view required_prefix) noexcept;

/*
 * Runtime isolation of one pack against a worktree root:
 *   - REQUIRE_OFFLINE_FIXTURE: a fixtures directory must exist;
 *   - DENY_LIVE_NET_ACTUATION: no URL argument in any stage;
 *   - allowed_toolchain_roots: every absolute stage path must be inside the
 *     worktree or one of the read-only roots;
 *   - NO_HOST_INSMOD / DENY_HOST_BLOCKDEV_WRITE: forbidden argv tokens.
 * Returns false with a typed error on the first violation.
 */
bool check_isolation(const DomainPackV2& pack,
                     const std::filesystem::path& worktree_root,
                     std::string* err);

/*
 * Injected stage transport.  The loader never touches the network itself: the
 * caller supplies the transport, and it is invoked once per stage ONLY after
 * check_isolation() accepted the whole pack.  A test can therefore count
 * calls exactly: an offline-fixture or network violation is 0 calls.
 */
using StageTransportFn = int (*)(void* context, const PackStageV2& stage);

struct StageRunReport {
    bool          ok{false};
    std::uint32_t stages_run{0};
    std::uint32_t transport_calls{0};
    std::string   error;
    /* Pack-run receipt emitted by the Landlock+seccomp stage jail
     * (REQ-08.2-07 / CW_PACK_NO_RECEIPT). */
    ::cyber::domain::DomainPackRunReceipt receipt;
};

StageRunReport run_stages(const DomainPackV2& pack,
                          const std::filesystem::path& worktree_root,
                          StageTransportFn transport, void* context);

/*
 * Source discovery under a worktree root.  Directories matching an excluded
 * glob are pruned (not merely filtered), symlinks are never followed, and the
 * surviving regular files are returned sorted as worktree-relative paths.
 */
struct DiscoveryResult {
    bool                     ok{false};
    std::vector<std::string> files;
    std::string              error;
};

DiscoveryResult discover_sources(const DomainPackV2& pack,
                                 const std::filesystem::path& worktree_root);

/*
 * Bounded read confined to worktree_root or one of allowed_toolchain_roots
 * (read-only).  A `..` component, an undeclared root, or a symlink whose
 * target escapes the allowed set is refused before any byte is read.  The
 * Landlock sandbox (cyber/sandbox.hpp) is the runtime enforcement of the same
 * policy; this gate is the in-process check and its typed refusal.
 */
struct ReadResult {
    bool        ok{false};
    std::string content;
    std::string error;
};

ReadResult read_within_toolchain_roots(const DomainPackV2& pack,
                                       const std::filesystem::path& worktree_root,
                                       const std::filesystem::path& target);

/*
 * Workspace-root hygiene guard: when DENY_PARENT_DIR_WRITES is set, a write
 * target must resolve inside worktree_root.  Always refuses a path with a
 * `..` component, and always refuses a target under a read-only toolchain
 * root.
 */
bool guard_write_path(const DomainPackV2& pack,
                      const std::filesystem::path& worktree_root,
                      const std::filesystem::path& target,
                      std::string* err);

/* Pre-flight shape-only secret scan.  Never reads a whole file into memory:
 * it inspects the name, the extension and at most the first 64 KiB. */
struct SecretFinding {
    std::string path;   /* Relative to the worktree root */
    std::string reason; /* Typed shape, e.g. "private-key-extension" */
};

struct SecretPreflightResult {
    bool                        enforced{false};
    bool                        clean{true};
    std::vector<SecretFinding>  quarantined;
};

/* Walk the worktree, skipping excluded globs, and quarantine secret-shaped
 * files.  A pack without ENFORCE_SECRET_PREFLIGHT is a no-op (clean). */
SecretPreflightResult preflight_secrets(const DomainPackV2& pack,
                                        const std::filesystem::path& worktree_root);

} // namespace cyber::domain::v2
