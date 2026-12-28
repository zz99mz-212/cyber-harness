#pragma once

/* ============================================================================
 * W16 - Plan 31 §7.3: Procedural Skill Compilation workflow contract.
 *
 *   SkillCompileProposal  what a sealed cluster proposes to compile
 *   SkillCertReceipt      the independent certificate over disjoint holdouts
 *
 * A skill is only certified when the exact one-sided Clopper-Pearson 95%
 * lower bound of its holdout parity is >= 0.90, the R19 ELF gate is clean and
 * the compiled artifact is SHA-pinned.  Anything else is a typed NODATA, never
 * a pass.  This header is self-contained (statistics + SHA only).
 * ========================================================================== */

#include "cyber/certify_v1.hpp" /* cyber::certify::clopper_pearson_lower */
#include "cyber/core.hpp"       /* cyber::core::sha256_hex */

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::iso {

inline constexpr double kSkillCp95Floor = 0.90;

struct SkillCompileProposal {
    std::string              cluster_id;
    std::vector<std::string> source_receipt_shas; /* P6 provenance chain */
    std::string              task_signature_glob;
    std::string              generated_cpp_path;
    std::string              compiled_so_path;
};

enum class SkillVerdict : uint8_t {
    Certified = 0,
    NoData    = 1,
    Rejected  = 2,
};

inline const char* skill_verdict_name(SkillVerdict verdict) noexcept {
    switch (verdict) {
        case SkillVerdict::Certified: return "Certified";
        case SkillVerdict::NoData:    return "NoData";
        case SkillVerdict::Rejected:  return "Rejected";
    }
    return "NoData";
}

/* Caller-supplied holdout evidence.  `so_sha256` is the SHA pin of the
 * compiled artifact; `r19_elf_clean` comes from the R19 ELF gate. */
struct SkillHoldoutEvidence {
    uint64_t    holdout_cases        = 0;
    uint64_t    exact_matches        = 0;
    double      median_latency_us    = 0.0;
    uint64_t    tokens_saved_per_call = 0;
    bool        r19_elf_clean        = false;
    std::string so_sha256;
};

struct SkillCertReceipt {
    std::string skill_id;
    std::string so_sha256;
    uint64_t    holdout_cases        = 0;
    uint64_t    exact_matches        = 0;
    double      cp95_lower_bound     = 0.0;
    double      median_latency_us    = 0.0;
    uint64_t    tokens_saved_per_call = 0;
    bool        r19_elf_clean        = false;
    std::string verdict;
    std::string receipt_sha256;
};

namespace detail {

inline bool is_hex64(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

inline std::string canonical(const SkillCertReceipt& r) {
    std::string out;
    out.reserve(512);
    out += "skill_id=" + r.skill_id;
    out += '\x1f';
    out += "so_sha256=" + r.so_sha256;
    out += '\x1f';
    out += "holdout_cases=" + std::to_string(r.holdout_cases);
    out += '\x1f';
    out += "exact_matches=" + std::to_string(r.exact_matches);
    out += '\x1f';
    out += "cp95_lower_bound=" + std::to_string(r.cp95_lower_bound);
    out += '\x1f';
    out += "median_latency_us=" + std::to_string(r.median_latency_us);
    out += '\x1f';
    out += "tokens_saved_per_call=" + std::to_string(r.tokens_saved_per_call);
    out += '\x1f';
    out += "r19_elf_clean=";
    out += r.r19_elf_clean ? "1" : "0";
    out += '\x1f';
    out += "verdict=" + r.verdict;
    return out;
}

} // namespace detail

/* The skill identity is a pure function of the proposal cluster and its
 * declared signature, so re-compiling the same cluster is idempotent. */
inline std::string skill_id_for(const SkillCompileProposal& p) {
    std::string key = "skill\x1f" + p.cluster_id + "\x1f" + p.task_signature_glob;
    return "skill-" + cyber::core::sha256_hex(key).substr(0, 32);
}

/* Certificates one skill.  Verdict vocabulary:
 *   CERTIFIED                    cp95 >= 0.90, R19 clean, SHA pinned
 *   NODATA:no-holdout            holdout_cases == 0
 *   NODATA:no-so-sha             so_sha256 is not a 64-hex pin
 *   NODATA:r19-elf-not-clean      R19 gate did not pass
 *   NODATA:cp95-below-floor       cp95 < 0.90
 *   RED:holdout-mismatch-count   exact_matches > holdout_cases
 * The cp95 bound is the exact Clopper-Pearson 95% lower bound, not a point
 * estimate. */
inline SkillCertReceipt certify_skill(const SkillCompileProposal& proposal,
                                      const SkillHoldoutEvidence& evidence) {
    SkillCertReceipt r;
    r.skill_id               = skill_id_for(proposal);
    r.so_sha256              = evidence.so_sha256;
    r.holdout_cases          = evidence.holdout_cases;
    r.exact_matches          = evidence.exact_matches;
    r.median_latency_us      = evidence.median_latency_us;
    r.tokens_saved_per_call  = evidence.tokens_saved_per_call;
    r.r19_elf_clean          = evidence.r19_elf_clean;

    if (evidence.holdout_cases > 0 && evidence.exact_matches <= evidence.holdout_cases) {
        r.cp95_lower_bound = cyber::certify::clopper_pearson_lower(
            evidence.exact_matches, evidence.holdout_cases, 0.95);
    }

    if (evidence.exact_matches > evidence.holdout_cases) {
        r.verdict = "RED:holdout-mismatch-count";
    } else if (evidence.holdout_cases == 0) {
        r.verdict = "NODATA:no-holdout";
    } else if (!detail::is_hex64(evidence.so_sha256)) {
        r.verdict = "NODATA:no-so-sha";
    } else if (!evidence.r19_elf_clean) {
        r.verdict = "NODATA:r19-elf-not-clean";
    } else if (r.cp95_lower_bound < kSkillCp95Floor) {
        r.verdict = "NODATA:cp95-below-floor";
    } else {
        r.verdict = "CERTIFIED";
    }

    r.receipt_sha256 = cyber::core::sha256_hex(detail::canonical(r));
    return r;
}

struct SkillArtifactCheck {
    bool        ok = false;
    std::string observed_sha256;
    std::string verdict;
};

/* Reads the compiled artifact and compares its bytes against the SHA pin.
 * A one-byte tamper (or a missing artifact) fails closed; the mismatch token
 * is the domain-pack SHA token used by the pack loader. */
inline SkillArtifactCheck verify_skill_artifact(const SkillCompileProposal& proposal,
                                                std::string_view expected_so_sha256) {
    SkillArtifactCheck out;
    std::ifstream in(proposal.compiled_so_path, std::ios::binary);
    if (!in) {
        out.verdict = "NODATA:so-missing";
        return out;
    }
    const std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    out.observed_sha256 = cyber::core::sha256_hex(bytes);
    if (!detail::is_hex64(expected_so_sha256)) {
        out.verdict = "NODATA:no-expected-sha";
        return out;
    }
    if (out.observed_sha256 != expected_so_sha256) {
        out.verdict = "RED:DOMAIN_PACK_SHA256_MISMATCH";
        return out;
    }
    out.ok      = true;
    out.verdict = "GREEN:sha-pinned";
    return out;
}

} // namespace cyber::iso
