#pragma once

/*
 * CYBER_DOMAIN_PACK_ABI_V1 - the versioned C ABI for pluggable project domain
 * packs (Plan 30 §12.3, Appendix F.3).
 *
 * A domain pack is a shared object that exports exactly one required symbol,
 * `cyber_domain_pack_manifest_v1`, returning a pointer to a static
 * `CyberPackManifestV1`, plus an optional `cyber_domain_pack_verify_v1`
 * invariant checker that runs strictly inside the L5 judge plane.
 *
 * The manifest is a C struct so a pack may be written in C or C++.  The
 * loader (`src/core/domain_pack_loader.cpp`) is C++ and is declared at the
 * bottom of this header behind `__cplusplus`.
 *
 * Invariants enforced by the loader:
 *   - abi_version == CYBER_DOMAIN_PACK_ABI_V1 and struct_size == sizeof(manifest)
 *   - SHA-256 pin of the shared object
 *   - test_cmd is a real oracle (no -fsyntax-only / `true` / `echo PASS`)
 *   - R19 symbol hygiene: no NIST/NSA crypto symbol in the pack's ELF
 *   - worktree_root confinement: no manifest command may name a path outside
 *     the project worktree (Landlock is the product's runtime enforcement).
 */

#include <cstddef>
#include <cstdint>

#if defined(__cplusplus)
inline constexpr std::uint32_t CYBER_DOMAIN_PACK_ABI_V1 = 1u;
extern "C" {
#else
#define CYBER_DOMAIN_PACK_ABI_V1 1u
#endif

/*
 * Capability-mask bits for a domain pack (Plan 08 §4, REQ-08.2-07).  A pack's
 * requested mask is declared in manifest.reserved_flags; when zero the loader
 * supplies the conservative default (read core tree + write scratch).  The
 * granted mask is the intersection-only subset the sandbox actually allows:
 * network is always denied by default and unknown bits fail closed.
 */
typedef enum CyberPackCapabilityV1 {
    CYBER_PACK_CAP_NONE              = 0u,
    CYBER_PACK_CAP_FS_READ           = 1u << 0,
    CYBER_PACK_CAP_FS_WRITE_SCRATCH  = 1u << 1,
    CYBER_PACK_CAP_EXEC              = 1u << 2,
    CYBER_PACK_CAP_NETWORK           = 1u << 3, /* Never granted by default */
    CYBER_PACK_CAP_UNKNOWN_MASK      = 0xffffffffu
} CyberPackCapabilityV1;

typedef struct CyberPackManifestV1 {
    uint32_t    abi_version;    /* Must equal CYBER_DOMAIN_PACK_ABI_V1 */
    uint32_t    struct_size;    /* Must equal sizeof(CyberPackManifestV1) */
    const char* pack_id;        /* e.g. "generic.cpp23.cmake" */
    const char* language_set;   /* CSV: "cpp,csharp,rust,ts,python,go" */
    const char* build_cmd;      /* Executable argv template (no shell injection) */
    const char* test_cmd;       /* Executable argv template (rejects -fsyntax-only) */
    const char* bench_cmd;      /* Optional benchmark harness or NULL -> NODATA */
    const char* rights_policy;  /* "OPERATOR_OWNED" | "PERMISSIVE_OSS" | "QUARANTINE" */
    uint64_t    max_rss_bytes;  /* Per-project governor ceiling override (<= host cap) */
    uint32_t    max_worktrees;  /* Concurrent U01 worktree cap */
    uint32_t    reserved_flags; /* CyberPackCapabilityV1 requested mask (0 => default) */
} CyberPackManifestV1;

typedef struct CyberOracleVerdictV1 {
    int32_t     exit_code;      /* 0 = pass, nonzero = fail, -1 = NODATA */
    double      metric_value;   /* Primary scalar metric or NaN if NODATA */
    const char* metric_name;    /* e.g. "p99_us", "kill_rate" */
    const char* reason_code;    /* "OK" | "NODATA:<reason>" | "FAIL:<reason>" */
    char        evidence_sha256[65]; /* NUL-terminated hex SHA-256 of oracle output */
} CyberOracleVerdictV1;

/* Required exported symbol in dynamic domain packs. */
typedef const CyberPackManifestV1* (*CyberPackManifestFn)(void);

/* Optional custom domain invariant checker (runs strictly inside L5). */
typedef int32_t (*CyberPackVerifyFn)(const char*        worktree_root,
                                     const char*        changed_files_json,
                                     CyberOracleVerdictV1* out_verdict);

#if defined(__cplusplus)
} /* extern "C" */

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::domain {

/* Forward declarations of the judge-plane types used by the extension
 * interface.  The real definitions live in cyber/contracts.hpp and
 * cyber/pipeline.hpp; keeping them out of this ABI header keeps it light. */
namespace metrology {
struct VerifierCalibrationResult;
}
namespace pipeline {
struct ChangesetVerifyRequest;
struct ChangesetVerifyReport;
}

/*
 * IProjectDomainPack - the C++23 extension contract of Plan 30 §12.3, backed
 * by CYBER_DOMAIN_PACK_ABI_V1.  A pack adapter exposes its manifest identity
 * plus the calibration and verification oracles the L5 judge plane consumes.
 *
 * Isolation invariant: a pack MUST never read or write outside
 * req.worktree_root (CW_M_PROJECT_STATE_BLEED).  The loader refuses a manifest
 * that names an outside path; Landlock is the runtime enforcement.
 */
class IProjectDomainPack {
public:
    virtual ~IProjectDomainPack() = default;
    virtual std::string_view pack_id() const noexcept = 0;
    virtual metrology::VerifierCalibrationResult calibrate(
        const std::filesystem::path& wt_root) = 0;
    virtual pipeline::ChangesetVerifyReport verify(
        const pipeline::ChangesetVerifyRequest& req) = 0;
};

/* Declared rights policy of a pack manifest. */
enum class PackRightsPolicy : std::uint8_t {
    OperatorOwned = 0,
    PermissiveOss = 1,
    Quarantine    = 2,
    Unknown       = 3,
};

/* Map the manifest's rights_policy string; an absent/unknown policy is
 * Unknown, never an implicit grant. */
PackRightsPolicy domain_pack_rights_policy(const char* manifest_policy) noexcept;

/* QUARANTINE (and an unknown policy) may never be exported or transferred. */
bool domain_pack_may_export(PackRightsPolicy policy) noexcept;

/*
 * Pack-run receipt (Plan 08 §4, REQ-08.2-07 / CW_PACK_NO_RECEIPT).  Every
 * load and every verify call runs under the Landlock ABI 6 + seccomp no-net
 * jail and produces this receipt.  `observed_syscalls` is a typed NODATA
 * because this backend has no syscall tracer; it is never a fabricated zero.
 */
struct DomainPackRunReceipt {
    std::string pack_id;
    std::string manifest_sha256;
    uint32_t    requested_mask = 0;
    uint32_t    granted_mask = 0;
    std::string observed_syscalls = "NODATA:no-syscall-tracer";
    uint64_t    files_read = 0;
    uint64_t    files_written = 0;
    int         exit_code = -1;
    std::string verdict; /* "OK" | "RED:PACK_ESCAPE" | "RED:PACK_NO_RECEIPT" | typed error */
    bool        sandbox_enforced = false;
    bool        landlock_enforced = false;
    bool        seccomp_enforced = false;
    double      spawn_latency_ms = 0.0;
    std::string detail;
    std::string to_json() const;
};

/*
 * One loaded pack.  The handle is owned: the pack stays mapped until this
 * object is destroyed or move-assigned.  `load_error` is empty on success and
 * a typed reason otherwise:
 *
 *   DOMAIN_PACK_READ_FAILED:<reason> | DOMAIN_PACK_TOO_LARGE
 *   DOMAIN_PACK_SHA256_MISMATCH
 *   DOMAIN_PACK_R19_CRYPTO_SYMBOL:<symbol>
 *   DLOPEN_FAILED:<dlerror>
 *   MISSING_MANIFEST_SYMBOL | NULL_MANIFEST
 *   ABI_VERSION_OR_SIZE_MISMATCH
 *   DOMAIN_PACK_MISSING_PACK_ID | DOMAIN_PACK_MISSING_BUILD_CMD
 *   HONESTY_FLOOR_REJECTED_SYNTAX_ONLY_TEST_CMD
 *   DOMAIN_PACK_UNKNOWN_RIGHTS_POLICY:<value>
 *   DOMAIN_PACK_QUARANTINE_FOR_HOST_PROJECT
 *   DOMAIN_PACK_PATH_OUTSIDE_WORKTREE:<path>
 *   NODATA:pack-sandbox-unavailable:<reason>
 *   RED:PACK_CAPABILITY_DENIED:<mask>
 *   RED:PACK_ESCAPE:<detail>
 */
struct LoadedDomainPack {
    void*                 dl_handle{nullptr};
    CyberPackManifestV1   manifest{};
    CyberPackVerifyFn     verify_fn{nullptr};
    std::string           pack_sha256;
    std::string           load_error;
    /* Pack-run receipt emitted by the sandboxed load. Empty verdict means no
     * receipt exists; run_native_domain_pack_verify() refuses that case with
     * RED:PACK_NO_RECEIPT. */
    DomainPackRunReceipt  receipt;
    /* Sandbox paths preserved for the verify jail. */
    std::string           sandbox_scratch;
    std::string           sandbox_worktree_root;
    std::vector<std::string> sandbox_read_only_paths;

    LoadedDomainPack() = default;
    ~LoadedDomainPack();
    LoadedDomainPack(const LoadedDomainPack&) = delete;
    LoadedDomainPack& operator=(const LoadedDomainPack&) = delete;
    LoadedDomainPack(LoadedDomainPack&& other) noexcept;
    LoadedDomainPack& operator=(LoadedDomainPack&& other) noexcept;
};

/* Canonical SHA-256 over the manifest fields (the pack's manifest_sha256). */
std::string domain_pack_manifest_sha256(const CyberPackManifestV1& manifest);

/*
 * Typed result of running the pack's optional verify symbol.  `ok` is true
 * only when the sandbox applied AND verify_fn returned 0.  A denied network
 * or filesystem syscall attempt (errno EPERM/EACCES / negative return) is
 * RED:PACK_ESCAPE; a missing load receipt is RED:PACK_NO_RECEIPT.  On any
 * sandbox setup failure verify_fn is never called.
 */
struct DomainPackVerifyResult {
    bool                  ok = false;
    int32_t               return_code = 0;
    CyberOracleVerdictV1  verdict{};
    DomainPackRunReceipt  receipt;
    std::string           error;
    std::string           to_json() const;
};

DomainPackVerifyResult run_native_domain_pack_verify(
    const LoadedDomainPack&       pack,
    const std::filesystem::path&  worktree_root,
    std::string_view              changed_files_json);

/*
 * Load one native domain pack.
 *
 * `expected_sha256` is the pin.  `computed_sha256` may be supplied by a caller
 * that already hashed the file; when empty the loader hashes the bytes itself.
 * `worktree_root`, when non-empty, is the only tree the manifest may name.
 */
LoadedDomainPack load_native_domain_pack(const std::filesystem::path& so_path,
                                         std::string_view           expected_sha256,
                                         std::string_view           computed_sha256 = {},
                                         const std::filesystem::path& worktree_root = {});

/* Validate one manifest against the ABI, honesty floor, rights policy and
 * worktree confinement WITHOUT dlopen (used for declarative manifests). */
bool validate_domain_pack_manifest(const CyberPackManifestV1&  manifest,
                                   const std::filesystem::path& worktree_root,
                                   std::string*                err);

} // namespace cyber::domain
#endif /* __cplusplus */
