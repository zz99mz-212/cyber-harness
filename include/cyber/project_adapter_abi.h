#ifndef CYBER_PROJECT_ADAPTER_ABI_H
#define CYBER_PROJECT_ADAPTER_ABI_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CYBER_ADAPTER_ABI_VERSION 0x00010000u

#define CYBER_PACK_SUPPORTS_CFG_DFG      (1u << 0)
#define CYBER_PACK_SUPPORTS_LINKER_MAP   (1u << 1)
#define CYBER_PACK_SUPPORTS_AVX2_PARITY  (1u << 2)

#define CYBER_PRIVACY_PRIVATE_ONLY       (1u << 0)

typedef struct alignas(64) CyberLanguagePackSpec {
    char     lang_id[32];           /* "cpp", "rust", "csharp", "python", "go", "ts" */
    char     ts_grammar_so[256];    /* Path to compiled Tree-sitter v0.26 grammar shared object */
    char     lsp_cmd[256];          /* e.g. "clangd --background-index" */
    char     mutator_kind[32];      /* "mull-ir" | "cargo-mutants" | "stryker" | "ast-mut" */
    char     build_cmd[256];        /* Scoped build template with {target} placeholder */
    char     test_cmd[256];         /* Scoped test template with {symbol} / {test_target} */
    uint32_t flags;                 /* SUPPORTS_CFG_DFG | SUPPORTS_LINKER_MAP | SUPPORTS_AVX2_PARITY */
    uint32_t reserved;
} CyberLanguagePackSpec;

typedef struct alignas(64) CyberProjectProfile {
    uint32_t abi_version;
    uint32_t pack_count;
    char     project_id[64];
    char     repo_root[512];
    uint8_t  manifest_sha256[32];   /* Pinned to receipts; drift triggers P0 re-sync */
    uint64_t ram_ceiling_bytes;
    uint64_t vram_ceiling_bytes;
    uint64_t storage_ceiling_bytes;
    uint32_t privacy_flags;         /* PRIVATE_ONLY = 1 << 0 */
    uint32_t quiet_start_hour;      /* 0..23 */
    uint32_t quiet_end_hour;        /* 0..23 */
} CyberProjectProfile;

#ifdef __cplusplus
static_assert(alignof(CyberLanguagePackSpec) == 64, "CyberLanguagePackSpec must be 64-byte aligned");
static_assert(alignof(CyberProjectProfile) == 64, "CyberProjectProfile must be 64-byte aligned");
#endif

int32_t cyber_project_discover(const char* repo_root, CyberProjectProfile* out_profile);
int32_t cyber_project_register_pack(const CyberLanguagePackSpec* pack);
int32_t cyber_project_compute_liveness(const char* repo_root, uint32_t* out_live_nodes, uint32_t* out_orphans);

#ifdef __cplusplus
}
#endif

#endif /* CYBER_PROJECT_ADAPTER_ABI_H */
