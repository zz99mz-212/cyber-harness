#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::license {

struct LicensePayload {
    std::string license_id;
    std::string customer;
    std::string hardware_fingerprint_sha256;
    std::string tier; /* "COMMUNITY" | "PRO" | "ENTERPRISE" */
    uint64_t    expires_epoch_sec = 0;
    std::string signature_hex;
};

struct SpinoutConfig {
    /* Relative directory or file prefixes to exclude from private product export */
    std::vector<std::string> strip_rel_paths;
    /* Dynamically supplied forbidden tokens to scan for zero leakage (case-insensitive) */
    std::vector<std::string> forbidden_tokens;
    bool                     enforce_private_only = true;
};

struct TokenHit {
    std::string rel_path;
    size_t      line_number = 0;
    std::string matched_token;
};

struct SpinoutReport {
    bool                  success        = false;
    size_t                files_copied   = 0;
    size_t                files_stripped = 0;
    std::vector<TokenHit> leaked_hits;
    std::string           error_code; /* "OK" or a typed SUP09_* / CW_SPINOUT_LEAK / IO_ERROR */
    std::string           detail;
    /* Files that were refused (0 on success). A refused export writes no bundle. */
    size_t                files_refused  = 0;
    /* SHA-256 of the emitted .cyber/RIGHTS_MANIFEST.json (empty on refusal).
     * It is a pure function of the exported bytes, so a re-export of the same
     * bundle yields the same value. */
    std::string           manifest_sha256;
    /* SHA-256 over every file in the published bundle except the receipt
     * itself, in sorted path order as "<rel>\0<file-sha256>\n". The receipt
     * binds it, so the exported bytes are independently checkable. Empty on
     * refusal. */
    std::string           bundle_sha256;
};

/* Hardware fingerprint & offline signed license verification */
std::string compute_hardware_fingerprint(std::string_view machine_id,
                                         std::string_view cpu_model);

std::string sign_license_payload(const LicensePayload& payload,
                                 std::string_view secret_key);

bool verify_offline_license(const LicensePayload& payload,
                            std::string_view current_hw_fingerprint,
                            uint64_t now_epoch_sec,
                            std::string_view verify_key,
                            std::string& out_reason);

/* Recursive case-insensitive token scanner (used for spinout leak & hygiene audits) */
std::vector<TokenHit> scan_tree_for_tokens(const std::string& root_dir,
                                           const std::vector<std::string>& forbidden_tokens);

/* Export clean private commercial product tree and verify zero leaked domain tokens */
SpinoutReport export_private_product(const std::string& src_root,
                                     const std::string& out_dir,
                                     const SpinoutConfig& cfg);

} // namespace cyber::license
