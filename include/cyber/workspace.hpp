#pragma once

/*
 * Plan 19 §2-§3 identity/ownership layer.
 *
 * This header defines the user-owned workspace registry: the durable record of
 * which repositories exist, where their locator is, and what may be done with
 * each one.  It deliberately does NOT contain a knowledge-graph index yet.
 *
 * Identity is not location
 * ------------------------
 * `repo_uid` is minted once and is never derived from a path.  A scan matches
 * observations against the registry in this order, first hit wins:
 *
 *     (st_dev, st_ino) -> git root commit -> tree hash -> manifest set -> path
 *
 * Path is the last resort and is recorded as `identity:path-only`.  A move or
 * rename therefore preserves `repo_uid`; a byte-identical copy is reported as a
 * duplicate of the same identity (only one canonical path is `present`), and a
 * copy whose content differs gets a fresh `repo_uid` (fork).  Two repositories
 * with the same basename but different inodes are always two identities.
 * Locators are `fs::weakly_canonical`, so a symlinked path and its real path
 * are one identity.  Content facts (root commit, tree hash, manifest set)
 * mint the uid; dev/ino/rel are entropy only when no content fact exists.
 *
 * Rights and privacy are default-deny
 * -----------------------------------
 * A repository with no readable LICENSE* file is `UnknownQuarantine`, never
 * permissive.  `OwnerAuthorized` requires the workspace owner-authorization
 * phrase (`owner-authorized`, case-insensitive) in a LICENSE* file.
 * `Permissive` requires an actual MIT/Apache/BSD/ISC grant.  Privacy defaults to
 * `LocalOnly`; nothing in this layer promotes a repository to `Public`.
 *
 * Registry file format (canonical JSON, written atomically)
 * ---------------------------------------------------------
 *   {"schema_version":1,"generation":<n>,"repos":[
 *     {"repo_uid":"repo_...","root_path":"/abs/path","dev":<u64>,"ino":<u64>,
 *      "git_root_commit":"<sha|>","tree_hash":"<sha|>",
 *      "manifests":["CMakeLists.txt",...],
 *      "rights":"OwnerAuthorized|Permissive|UnknownQuarantine",
 *      "privacy":"LocalOnly|Internal|Public",
 *      "last_seen_ns":<u64>,"present":true,
 *      "repo_rights":"OperatorOwned|PermissiveOss|CopyleftGpl|Quarantine"}, ...],
 *    "duplicates":[{"duplicate_of":"repo_...","root_path":"/abs/path",
 *                   "content_hash":"<sha|>"}, ...]}
 *
 * `repos` is sorted by `repo_uid`, manifests are sorted and unique, and every
 * string is JSON-escaped deterministically.  Empty `git_root_commit` or
 * `tree_hash` is NODATA (no git / no stable content identity), never a claim.
 * `repo_rights` and `duplicates` are additive to schema 1: an older file omits
 * them and loads with the historical defaults, while a malformed value is
 * refused.  A duplicate is a link, never a second repo row.
 */

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::workspace {

enum class RightsClass : uint8_t {
    OwnerAuthorized  = 0,
    Permissive       = 1,
    UnknownQuarantine = 2,
};

/*
 * Ownership-aware rights vocabulary of Plan 30 M05 / REQ-30-08, matching
 * CyberPackRightsPolicyV2.  `RightsClass` above is the *licence-file*
 * measurement; this is the repo-level class that combines ownership (a
 * canonical operator-workspace repo) with the measured licence obligation:
 *
 *   OperatorOwned  a canonical $HOME/Documents/Github repo, no third-party
 *                  subtree component, no stronger licence marker
 *   PermissiveOss  an MIT/Apache-2.0/BSD/ISC grant was measured
 *   CopyleftGpl    a GPL/LGPL/AGPL/copyleft marker was measured (strongest
 *                  obligation; it survives operator ownership)
 *   Quarantine     default-deny: unknown outside path, a dependency/VCS
 *                  subtree (node_modules/vendor/third_party/.nuget/.git), or
 *                  no readable licence outside the operator workspace
 *
 * A class is information, not a blanket block: locally-owned material stays
 * usable for local purposes (see decide_use), while Export/Publish remain
 * governed by the licence obligation the class records.
 */
enum class RepoRightsClass : uint8_t {
    OperatorOwned = 0,
    PermissiveOss = 1,
    CopyleftGpl   = 2,
    Quarantine    = 3,
};

/* Stable names / lossless parsing.  Unknown text parses to Quarantine. */
const char* repo_rights_name(RepoRightsClass cls) noexcept;
bool        parse_repo_rights(std::string_view name, RepoRightsClass& out) noexcept;

/* The operator workspace root: $CYBER_WORKSPACE_ROOT when set, else
 * $HOME/Documents/Github, else empty (and then everything is Quarantine). */
std::filesystem::path operator_workspace_root();

/* True iff `p` (weakly canonical) is under the operator workspace root and
 * none of its components is a dependency/VCS subtree. */
bool is_operator_workspace_path(const std::filesystem::path& p);

/* Classify one repository root.  Ownership is canonical-path based
 * (fs::weakly_canonical), so a symlinked path and its real path agree.
 * Absence of licence outside the operator workspace is Quarantine, never
 * an implicit grant. */
RepoRightsClass classify_repo_rights(const std::filesystem::path& repo_root);
RepoRightsClass classify_repo_rights(const std::filesystem::path& repo_root,
                                     const std::filesystem::path& workspace_root);

enum class PrivacyClass : uint8_t {
    LocalOnly = 0,
    Internal  = 1,
    Public    = 2,
};

/*
 * Purpose-based use rights.
 *
 * A licence class is *information*, not a blanket block.  Reading, indexing,
 * analysing, building, training on, packing, transferring, exporting or
 * publishing a copy that already sits in the operator's local workspace and is
 * owned by him needs no licence step: by the operator's decision every
 * locally-owned workspace project is usable for every purpose.  The one hard
 * boundary is material whose rights are genuinely unknown and which is not
 * locally owned: it stays quarantined.
 *
 * `decide_use` is total and deterministic over (RightsBasis, UsePurpose) and
 * delegates to the single authority `cyber::kg::decide_provenance_use`
 * (include/cyber/transfer_ledger.hpp).  The authority's outcome is:
 *
 *   basis                                any purpose
 *   -----------------------------------  ---------------------------
 *   operator_owned                       Allow
 *   UnknownQuarantine and not owned      Deny
 *   otherwise                            the workspace licence policy:
 *     local purpose, not owned             NoData
 *     Export/Publish, third-party licence  RequireAuthorization
 *     Export/Publish, owner grant          RequireAuthorization
 *     Export/Publish, otherwise            Deny
 *
 * "otherwise" is a measured licence that is not locally owned: it never
 * becomes Allow.  For local purposes - including Transfer, Train and Pack -
 * a non-owned entry is NoData, never a guess.  A third-party licence stays
 * recorded in the basis even when local use is allowed: local training or
 * copying does not erase it, and any redistribution remains governed by it.
 * Quarantine is never promoted to Allow for a non-local work.
 */
enum class UsePurpose : uint8_t {
    LocalIndex     = 0,
    LocalAnalysis  = 1,
    BuildAndTest   = 2,
    InternalStudy  = 3,
    Transfer       = 4,
    Export         = 5,
    Publish        = 6,
    Train          = 7,
    Pack           = 8,
};

enum class RightsDecision : uint8_t {
    Allow                = 0,
    RequireAuthorization = 1,
    Deny                 = 2,
    NoData               = 3,
};

/* The measured facts a decision is made from.  `reason` is explanatory only;
 * it never changes the decision. */
struct RightsBasis {
    RightsClass cls                = RightsClass::UnknownQuarantine;
    bool        operator_owned     = false; /* present in the operator's local workspace */
    bool        owner_authorized   = false; /* signed owner grant on record */
    bool        third_party_license = false; /* a real third-party licence grant applies */
    std::string reason;
};

struct RepoEntry {
    std::string              repo_uid;
    std::string              root_path;    /* canonical locator, never identity */
    uint64_t                 dev = 0;
    uint64_t                 ino = 0;
    std::string              git_root_commit; /* NODATA: empty when no git */
    std::string              tree_hash;       /* NODATA: empty when unstable */
    std::vector<std::string> manifests;
    RightsClass              rights  = RightsClass::UnknownQuarantine;
    PrivacyClass             privacy = PrivacyClass::LocalOnly;
    uint64_t                 last_seen_ns = 0; /* max observed mtime, deterministic */
    bool                     present = false;
    RepoRightsClass          repo_rights = RepoRightsClass::Quarantine;
};

/* A byte-identical repo observed at `root_path` that resolves to the
 * canonical identity `duplicate_of` (same content hash).  It is a link, not
 * a second repository: it never becomes a second RepoEntry. */
struct DuplicateLink {
    std::string duplicate_of;  /* canonical repo_uid */
    std::string root_path;     /* canonical locator of the duplicate */
    std::string content_hash;  /* shared tree_hash; empty = NODATA */
};

struct ScanLimits {
    uint32_t max_depth     = 4;
    uint64_t max_entries   = 100000;
    uint64_t max_bytes_read = 64ull << 20;
};

struct ScanResult {
    std::vector<RepoEntry>     repos;
    std::vector<DuplicateLink> duplicates; /* linked, never double-counted */
    std::vector<std::string>   warnings;
    size_t                     skipped   = 0;
    bool                       truncated = false;
};

/* Typed result of a registry mutation.  `detail` is a stable token:
 *   NODATA:registry-corrupt:<json|schema|field:<name>|duplicates>
 *   NODATA:registry-io:<path>
 *   REFUSED:registry-duplicate-root:<path>
 *   REFUSED:registry-duplicate-repo-uid:<uid>
 * A failed load never replaces the in-memory registry with an empty one. */
struct RegistryStatus {
    enum class Code : uint8_t {
        Ok = 0,
        Io,
        CorruptJson,
        UnsupportedSchema,
        InvalidField,
        DuplicateRoot,
        DuplicateRepoUid,
    };
    Code        code = Code::Ok;
    std::string detail;
    bool ok() const noexcept { return code == Code::Ok; }
};

class WorkspaceRegistry {
public:
    ScanResult scan(const std::filesystem::path& root, const ScanLimits& limits = {});

    /* Best-effort merge (historical API): applies the scan and records
     * duplicate links.  Use merge_checked when a duplicate root binding must
     * be refused with a typed error. */
    void merge(const ScanResult& result);
    RegistryStatus merge_checked(const ScanResult& result);

    bool save(const std::filesystem::path& path) const;
    bool load(const std::filesystem::path& path);

    /* Typed variants: save refuses an internally inconsistent registry,
     * load distinguishes a corrupt file from an absent one and leaves the
     * current registry untouched on every failure. */
    RegistryStatus save_checked(const std::filesystem::path& path) const;
    RegistryStatus load_checked(const std::filesystem::path& path);

    const std::vector<RepoEntry>&     entries() const noexcept { return entries_; }
    const std::vector<DuplicateLink>& duplicates() const noexcept { return duplicates_; }
    std::string                       to_canonical_json() const;
    uint64_t                          generation() const noexcept { return generation_; }

private:
    std::vector<RepoEntry>     entries_;
    std::vector<DuplicateLink> duplicates_;
    uint64_t                   generation_ = 0;
    std::filesystem::path      pending_scan_root_;
};

/* Classify a repository root from LICENSE* files only (bounded read).
 * Absence of a license file is UnknownQuarantine, never Permissive. */
RightsClass classify_rights(const std::filesystem::path& repo_root);

/* Stable names for logs and receipts. */
const char* use_purpose_name(UsePurpose purpose) noexcept;
const char* rights_decision_name(RightsDecision decision) noexcept;
const char* rights_class_name(RightsClass cls) noexcept;

/* Decide one use from a measured basis by delegating to the single rights
 * authority. A locally-owned basis is Allow for every purpose; unknown rights
 * that are not local are Deny for every purpose; a measured licence that is not
 * local follows the workspace licence policy. */
RightsDecision decide_use(const RightsBasis& basis, UsePurpose purpose) noexcept;

/* Build the basis for a registry entry.  Presence in the local workspace is
 * ownership (`operator_owned`); the licence class is recorded as provenance. */
RightsBasis basis_for(const RepoEntry& entry);

/* Pure composition of basis_for + decide_use. */
RightsDecision decide_repo_use(const RepoEntry& entry, UsePurpose purpose);

} // namespace cyber::workspace
