#include "cyber/workspace.hpp"

#include "cyber/transfer_ledger.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::workspace::PrivacyClass;
using cyber::workspace::RegistryStatus;
using cyber::workspace::RepoEntry;
using cyber::workspace::RepoRightsClass;
using cyber::workspace::RightsBasis;
using cyber::workspace::RightsClass;
using cyber::workspace::RightsDecision;
using cyber::workspace::ScanLimits;
using cyber::workspace::ScanResult;
using cyber::workspace::UsePurpose;
using cyber::workspace::WorkspaceRegistry;

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_failed;                                                               \
            return false;                                                             \
        }                                                                             \
    } while (0)

void write_text(const fs::path& p, const std::string& content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

void write_sparse(const fs::path& p, uint64_t size) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.seekp(static_cast<std::streamoff>(size - 1));
    ofs.put('\0');
}

std::string read_all(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

fs::path make_root(const std::string& tag) {
    static int counter = 0;
    const fs::path base = "/tmp/opencode";
    std::error_code ec;
    fs::create_directories(base, ec);
    const fs::path p =
        base / (tag + "_" + std::to_string(::getpid()) + "_" + std::to_string(counter++));
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

const RepoEntry* find_by_path(const ScanResult& r, const fs::path& p) {
    std::error_code ec;
    const std::string canon = fs::canonical(p, ec).string();
    for (const auto& e : r.repos) {
        if (e.root_path == canon) return &e;
    }
    return nullptr;
}

const RepoEntry* find_by_uid(const std::vector<RepoEntry>& entries, const std::string& uid) {
    for (const auto& e : entries) {
        if (e.repo_uid == uid) return &e;
    }
    return nullptr;
}

size_t count_by_uid(const std::vector<RepoEntry>& entries, const std::string& uid) {
    size_t n = 0;
    for (const auto& e : entries) {
        if (e.repo_uid == uid) ++n;
    }
    return n;
}

bool has_manifest(const RepoEntry& e, const std::string& m) {
    return std::find(e.manifests.begin(), e.manifests.end(), m) != e.manifests.end();
}

bool has_warning(const ScanResult& r, const std::string& prefix) {
    for (const auto& w : r.warnings) {
        if (w.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

bool has_warning_containing(const ScanResult& r, const std::string& needle) {
    for (const auto& w : r.warnings) {
        if (w.find(needle) != std::string::npos) return true;
    }
    return false;
}

const char* kMit =
    "MIT License\n\nCopyright (c) 2026 Example\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    "of this software and associated documentation files (the \"Software\"), to deal\n"
    "in the Software without restriction.\n";

const char* kOwner =
    "Copyright (c) 2026 The Owner. All rights reserved.\n"
    "Owner-authorized for local analysis inside this workspace only.\n";

const char* kApache =
    "Apache License\nVersion 2.0, January 2004\nhttp://www.apache.org/licenses/\n";

const char* kBsd =
    "BSD 3-Clause License\n\nRedistribution and use in source and binary forms, with or "
    "without modification, are permitted provided that the following conditions are met.\n";

const char* kIsc =
    "ISC License\n\nPermission to use, copy, modify, and/or distribute this software for "
    "any purpose with or without fee is hereby granted.\n";

const char* kGpl =
    "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"
    "Copyright (C) 2007 Free Software Foundation, Inc.\n"
    "Everyone is permitted to copy and distribute verbatim copies of this license document, "
    "but changing it is not allowed.\n";

/* Scoped environment override: restored on destruction. */
struct EnvGuard {
    std::string name;
    std::string saved;
    bool        had = false;
    explicit EnvGuard(const char* n) : name(n) {
        const char* v = std::getenv(n);
        had = v != nullptr;
        if (had) saved = v;
    }
    ~EnvGuard() {
        if (had) {
            ::setenv(name.c_str(), saved.c_str(), 1);
        } else {
            ::unsetenv(name.c_str());
        }
    }
    void set(const std::string& v) { ::setenv(name.c_str(), v.c_str(), 1); }
    void unset() { ::unsetenv(name.c_str()); }
};

/* Minimal canonical registry entry for hand-written fixture files. */
std::string entry_json(const std::string& uid, const std::string& root) {
    return "{\"repo_uid\":\"" + uid + "\",\"root_path\":\"" + root +
           "\",\"dev\":0,\"ino\":0,\"git_root_commit\":\"\",\"tree_hash\":\"\","
           "\"manifests\":[],\"rights\":\"UnknownQuarantine\","
           "\"privacy\":\"LocalOnly\",\"last_seen_ns\":0,\"present\":true,"
           "\"repo_rights\":\"Quarantine\"}";
}

bool test_discovery_identity_rights() {
    const fs::path root = make_root("ws_identity");

    /* alpha: fake git repo, C++ manifest, ignored node_modules/build. */
    write_text(root / "alpha" / ".git" / "HEAD", "ref: refs/heads/main\n");
    write_text(root / "alpha" / ".git" / "refs" / "heads" / "main",
               std::string(40, 'a') + "\n");
    write_text(root / "alpha" / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(alpha)\n");
    write_text(root / "alpha" / "src" / "main.cpp", "int main() { return 0; }\n");
    write_text(root / "alpha" / "node_modules" / "pkg" / "package.json", "{}\n");
    write_text(root / "alpha" / "build" / "artifact.txt", "ignored\n");

    /* beta: permissive MIT. */
    write_text(root / "beta" / "Cargo.toml", "[package]\nname=\"beta\"\n");
    write_text(root / "beta" / "LICENSE", kMit);

    /* gamma: proprietary with owner authorization. */
    write_text(root / "gamma" / "package.json", "{\"name\":\"gamma\"}\n");
    write_text(root / "gamma" / "LICENSE", kOwner);

    /* delta: manifest, no license => never permissive. */
    write_text(root / "delta" / "pyproject.toml", "[project]\nname=\"delta\"\n");

    /* sparse repo: a 1 GiB apparent file must not be hashed. */
    write_text(root / "sparse_repo" / "go.mod", "module example.com/sparse\n");
    write_text(root / "sparse_repo" / "note.txt", "small\n");
    write_sparse(root / "sparse_repo" / "big.bin", 1ull << 30);

    WorkspaceRegistry reg;
    const ScanLimits limits{};

    const ScanResult s1 = reg.scan(root, limits);
    CHECK(s1.truncated == false, "a sparse 1 GiB file must not truncate the scan");
    CHECK(s1.repos.size() == 5, "expected 5 repositories, got " + std::to_string(s1.repos.size()));
    CHECK(has_warning_containing(s1, "NODATA:sparse-full-hash"), "sparse file was not reported");

    const RepoEntry* alpha = find_by_path(s1, root / "alpha");
    CHECK(alpha != nullptr, "alpha not discovered");
    CHECK(has_manifest(*alpha, "CMakeLists.txt"), "alpha CMakeLists missing");
    CHECK(!has_manifest(*alpha, "node_modules/pkg/package.json"),
          "node_modules leaked into manifests");
    CHECK(alpha->git_root_commit.empty(),
          "fake git repo must report NODATA root commit, not a fabricated one");
    CHECK(has_warning_containing(s1, "NODATA:git-root-commit-unavailable"),
          "git NODATA path not reported");

    const RepoEntry* beta = find_by_path(s1, root / "beta");
    const RepoEntry* gamma = find_by_path(s1, root / "gamma");
    const RepoEntry* delta = find_by_path(s1, root / "delta");
    CHECK(beta != nullptr && beta->rights == RightsClass::Permissive, "MIT not Permissive");
    CHECK(gamma != nullptr && gamma->rights == RightsClass::OwnerAuthorized,
          "owner text not OwnerAuthorized");
    CHECK(delta != nullptr && delta->rights == RightsClass::UnknownQuarantine,
          "missing license must be UnknownQuarantine");
    CHECK(delta->privacy == PrivacyClass::LocalOnly, "privacy must default LocalOnly");
    CHECK(s1.skipped > 0, "ignored directories were not counted as skipped");

    const std::string uid_alpha = alpha->repo_uid;
    CHECK(!uid_alpha.empty(), "repo_uid was not minted");

    reg.merge(s1);
    CHECK(reg.generation() == 1, "generation must increment on merge");

    /* Move: inode match must preserve repo_uid. */
    fs::rename(root / "alpha", root / "alpha_moved");
    const ScanResult s2 = reg.scan(root, limits);
    const RepoEntry* moved = find_by_path(s2, root / "alpha_moved");
    CHECK(moved != nullptr, "moved repo not discovered");
    CHECK(moved->repo_uid == uid_alpha, "move changed repo_uid");
    reg.merge(s2);
    CHECK(count_by_uid(reg.entries(), uid_alpha) == 1, "move created a second identity");
    const RepoEntry* reg_alpha = find_by_uid(reg.entries(), uid_alpha);
    CHECK(reg_alpha != nullptr &&
              reg_alpha->root_path == fs::canonical(root / "alpha_moved").string(),
          "locator was not updated after move");

    /* Copy: identical tree is a duplicate, not a new identity. */
    fs::copy(root / "alpha_moved", root / "alpha_copy", fs::copy_options::recursive);
    const ScanResult s3 = reg.scan(root, limits);
    CHECK(has_warning(s3, "duplicate:"), "copy was not reported as a duplicate");
    CHECK(find_by_path(s3, root / "alpha_copy") == nullptr,
          "duplicate copy became a second identity in the scan");
    reg.merge(s3);
    CHECK(count_by_uid(reg.entries(), uid_alpha) == 1, "copy created a second registry identity");

    /* Manifest edit: tree hash changes, repo_uid is preserved by inode. */
    const RepoEntry* before_edit = find_by_uid(reg.entries(), uid_alpha);
    CHECK(before_edit != nullptr, "alpha missing before edit");
    const std::string old_tree = before_edit->tree_hash;
    write_text(root / "alpha_moved" / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(alpha)\n# edited\n");
    const ScanResult s4 = reg.scan(root, limits);
    const RepoEntry* edited = find_by_uid(s4.repos, uid_alpha);
    CHECK(edited != nullptr, "edited repo lost its identity");
    CHECK(edited->tree_hash != old_tree, "tree hash did not change after manifest edit");
    CHECK(edited->repo_uid == uid_alpha, "manifest edit changed repo_uid");
    reg.merge(s4);
    CHECK(reg.generation() == 4, "generation did not increment on every merge");

    /* Canonical JSON is sorted and deterministic; save/load is byte-identical. */
    const std::string canon = reg.to_canonical_json();
    CHECK(canon == reg.to_canonical_json(), "canonical JSON is not deterministic");
    std::vector<std::string> uids;
    const std::string key = "\"repo_uid\":\"";
    size_t pos = 0;
    while ((pos = canon.find(key, pos)) != std::string::npos) {
        pos += key.size();
        const size_t end = canon.find('"', pos);
        CHECK(end != std::string::npos, "malformed canonical JSON");
        uids.push_back(canon.substr(pos, end - pos));
        pos = end + 1;
    }
    CHECK(std::is_sorted(uids.begin(), uids.end()), "repo entries are not sorted by repo_uid");

    const fs::path f1 = root.parent_path() / (root.filename().string() + "_reg1.json");
    const fs::path f2 = root.parent_path() / (root.filename().string() + "_reg2.json");
    CHECK(reg.save(f1), "save failed");
    WorkspaceRegistry loaded;
    CHECK(loaded.load(f1), "load failed");
    CHECK(loaded.generation() == reg.generation(), "generation not round-tripped");
    CHECK(loaded.to_canonical_json() == canon, "loaded registry differs from original");
    CHECK(loaded.save(f2), "second save failed");
    CHECK(read_all(f1) == read_all(f2), "save/load round-trip is not byte-identical");
    return true;
}

bool test_sparse_budget() {
    const fs::path root = make_root("ws_sparse");
    write_text(root / "s" / "go.mod", "module example.com/s\n");
    write_text(root / "s" / "readme.txt", "hello\n");
    write_sparse(root / "s" / "huge.dat", 1ull << 30);

    WorkspaceRegistry reg;
    ScanLimits limits;
    limits.max_bytes_read = 4096;
    const ScanResult r = reg.scan(root, limits);
    CHECK(r.truncated == false,
          "sparse file consumed the byte budget (scan truncated unexpectedly)");
    CHECK(r.repos.size() == 1, "sparse repo not discovered");
    CHECK(has_warning_containing(r, "NODATA:sparse-full-hash"), "sparse NODATA not reported");
    return true;
}

bool test_truncation_explicit() {
    const fs::path root = make_root("ws_trunc");
    write_text(root / "t" / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");
    write_text(root / "t" / "a.txt", "0123456789\n");
    write_text(root / "t" / "b.txt", "abcdefghij\n");

    WorkspaceRegistry reg;
    ScanLimits by_entries;
    by_entries.max_entries = 1;
    const ScanResult r1 = reg.scan(root, by_entries);
    CHECK(r1.truncated, "max_entries truncation was silent");
    CHECK(has_warning_containing(r1, "NODATA:scan-truncated:max-entries"),
          "max_entries truncation warning missing");

    ScanLimits by_bytes;
    by_bytes.max_bytes_read = 1;
    const ScanResult r2 = reg.scan(root, by_bytes);
    CHECK(r2.truncated, "max_bytes_read truncation was silent");
    CHECK(has_warning_containing(r2, "NODATA:scan-truncated:max-bytes-read"),
          "max_bytes_read truncation warning missing");
    for (const auto& e : r2.repos) {
        CHECK(e.tree_hash.empty(), "truncated repo claimed a complete tree hash");
    }
    return true;
}

bool test_copy_without_registry() {
    const fs::path root = make_root("ws_incopy");
    write_text(root / "orig" / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");
    write_text(root / "orig" / "main.cpp", "int main() { return 0; }\n");
    fs::copy(root / "orig", root / "dup", fs::copy_options::recursive);

    WorkspaceRegistry reg;
    const ScanResult r = reg.scan(root, ScanLimits{});
    CHECK(r.repos.size() == 1, "two identical copies in one scan produced two identities");
    CHECK(has_warning(r, "duplicate:"), "in-scan duplicate not reported");
    return true;
}

bool test_depth_truncation() {
    const fs::path root = make_root("ws_depth");
    write_text(root / "a" / "b" / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");

    WorkspaceRegistry reg;
    ScanLimits shallow;
    shallow.max_depth = 0;
    const ScanResult r = reg.scan(root, shallow);
    CHECK(r.truncated, "max_depth cutoff was silent");
    CHECK(has_warning_containing(r, "NODATA:scan-truncated:max-depth"),
          "max_depth truncation warning missing");
    return true;
}

bool test_rights_classification() {
    const fs::path root = make_root("ws_rights");
    write_text(root / "mit" / "LICENSE", kMit);
    write_text(root / "apache" / "LICENSE", kApache);
    write_text(root / "bsd" / "LICENSE", kBsd);
    write_text(root / "isc" / "LICENSE", kIsc);
    write_text(root / "owner" / "LICENSE", kOwner);
    write_text(root / "reserved" / "LICENSE", "Copyright X. All rights reserved.\n");
    fs::create_directories(root / "none");

    CHECK(cyber::workspace::classify_rights(root / "mit") == RightsClass::Permissive,
          "MIT not permissive");
    CHECK(cyber::workspace::classify_rights(root / "apache") == RightsClass::Permissive,
          "Apache not permissive");
    CHECK(cyber::workspace::classify_rights(root / "bsd") == RightsClass::Permissive,
          "BSD not permissive");
    CHECK(cyber::workspace::classify_rights(root / "isc") == RightsClass::Permissive,
          "ISC not permissive");
    CHECK(cyber::workspace::classify_rights(root / "owner") == RightsClass::OwnerAuthorized,
          "owner authorization not detected");
    CHECK(cyber::workspace::classify_rights(root / "reserved") ==
              RightsClass::UnknownQuarantine,
          "all-rights-reserved text was treated as permissive");
    CHECK(cyber::workspace::classify_rights(root / "none") == RightsClass::UnknownQuarantine,
          "absence of a license was treated as permission");
    return true;
}

bool test_use_decisions() {
    /* Headline: a locally-owned work is usable for every purpose, including
     * export and publish.  The licence class is provenance, not a gate. */
    RepoEntry quarantine;
    quarantine.rights = RightsClass::UnknownQuarantine;
    quarantine.present = true;
    const RightsBasis qbasis = cyber::workspace::basis_for(quarantine);
    CHECK(qbasis.operator_owned, "present repo must be operator_owned");
    CHECK(!qbasis.owner_authorized && !qbasis.third_party_license,
          "quarantine must not claim an authorization or licence");
    CHECK(cyber::workspace::decide_use(qbasis, UsePurpose::LocalIndex) == RightsDecision::Allow,
          "local indexing of a quarantine repo must be allowed");
    CHECK(cyber::workspace::decide_use(qbasis, UsePurpose::LocalAnalysis) == RightsDecision::Allow,
          "local analysis of a quarantine repo must be allowed");
    CHECK(cyber::workspace::decide_use(qbasis, UsePurpose::BuildAndTest) == RightsDecision::Allow,
          "building a quarantine repo must be allowed");
    CHECK(cyber::workspace::decide_use(qbasis, UsePurpose::InternalStudy) == RightsDecision::Allow,
          "internal study of a quarantine repo must be allowed");
    CHECK(cyber::workspace::decide_use(qbasis, UsePurpose::Transfer) == RightsDecision::Allow,
          "clean-room transfer between local owned repos must be allowed");
    CHECK(cyber::workspace::decide_use(qbasis, UsePurpose::Train) == RightsDecision::Allow,
          "local training must be allowed");
    CHECK(cyber::workspace::decide_use(qbasis, UsePurpose::Pack) == RightsDecision::Allow,
          "local packing must be allowed");
    CHECK(cyber::workspace::decide_use(qbasis, UsePurpose::Export) == RightsDecision::Allow,
          "locally-owned export must be allowed");
    CHECK(cyber::workspace::decide_use(qbasis, UsePurpose::Publish) == RightsDecision::Allow,
          "locally-owned publish must be allowed");
    CHECK(cyber::workspace::decide_repo_use(quarantine, UsePurpose::Export) ==
              cyber::workspace::decide_use(qbasis, UsePurpose::Export),
          "decide_repo_use does not compose basis_for + decide_use");

    /* Owner-authorized local work: allowed for every purpose. */
    RepoEntry owner;
    owner.rights = RightsClass::OwnerAuthorized;
    owner.present = true;
    const RightsBasis obasis = cyber::workspace::basis_for(owner);
    CHECK(obasis.owner_authorized, "owner-authorized repo not recorded");
    CHECK(!obasis.third_party_license, "owner-authorized repo must not be third-party");
    CHECK(cyber::workspace::decide_use(obasis, UsePurpose::Export) == RightsDecision::Allow,
          "locally-owned owner-authorized export must be allowed");
    CHECK(cyber::workspace::decide_use(obasis, UsePurpose::Publish) == RightsDecision::Allow,
          "locally-owned owner-authorized publish must be allowed");
    CHECK(cyber::workspace::decide_use(obasis, UsePurpose::Transfer) == RightsDecision::Allow,
          "local clean-room transfer of an owner-authorized repo must be allowed");

    /* Permissive local work: allowed for every purpose; the third-party
     * licence stays recorded as provenance. */
    RepoEntry mit;
    mit.rights = RightsClass::Permissive;
    mit.present = true;
    const RightsBasis mbasis = cyber::workspace::basis_for(mit);
    CHECK(mbasis.third_party_license, "permissive repo not recorded as third-party");
    CHECK(cyber::workspace::decide_use(mbasis, UsePurpose::LocalAnalysis) ==
              RightsDecision::Allow,
          "permissive local analysis must be allowed");
    CHECK(cyber::workspace::decide_use(mbasis, UsePurpose::Train) == RightsDecision::Allow,
          "permissive local training must be allowed");
    CHECK(cyber::workspace::decide_use(mbasis, UsePurpose::Pack) == RightsDecision::Allow,
          "permissive local packing must be allowed");
    CHECK(cyber::workspace::decide_use(mbasis, UsePurpose::Export) == RightsDecision::Allow,
          "locally-owned permissive export must be allowed");
    CHECK(cyber::workspace::decide_use(mbasis, UsePurpose::Publish) == RightsDecision::Allow,
          "locally-owned permissive publish must be allowed");

    /* Absent locally: local use is NoData, never a guess; unknown rights are
     * the single hard quarantine boundary and are Deny for every purpose. */
    RepoEntry absent;
    absent.rights = RightsClass::Permissive;
    absent.present = false;
    CHECK(cyber::workspace::decide_repo_use(absent, UsePurpose::LocalIndex) ==
              RightsDecision::NoData,
          "a repo not present locally must not be allowed for local use");

    RepoEntry remote_unknown;
    remote_unknown.rights = RightsClass::UnknownQuarantine;
    remote_unknown.present = false;
    const RightsBasis rbasis = cyber::workspace::basis_for(remote_unknown);
    CHECK(!rbasis.operator_owned, "absent repo must not be operator_owned");

    /* An unmeasured basis never allows, for any purpose. */
    const UsePurpose all_purposes[] = {
        UsePurpose::LocalIndex, UsePurpose::LocalAnalysis, UsePurpose::BuildAndTest,
        UsePurpose::InternalStudy, UsePurpose::Transfer, UsePurpose::Export,
        UsePurpose::Publish, UsePurpose::Train, UsePurpose::Pack};
    const RightsBasis unmeasured;
    for (const UsePurpose p : all_purposes) {
        CHECK(cyber::workspace::decide_use(unmeasured, p) != RightsDecision::Allow,
              std::string("unmeasured basis allowed ") + cyber::workspace::use_purpose_name(p));
    }

    /* The single authority is what decide_use delegates to: the same basis
     * yields the same verdict through either entry point. */
    for (const UsePurpose p : all_purposes) {
        CHECK(cyber::workspace::decide_use(rbasis, p) ==
                  cyber::kg::decide_provenance_use(rbasis, p),
              std::string("decide_use disagrees with the authority for ") +
                  cyber::workspace::use_purpose_name(p));
        CHECK(cyber::workspace::decide_use(qbasis, p) ==
                  cyber::kg::decide_provenance_use(qbasis, p),
              std::string("decide_use disagrees with the authority for ") +
                  cyber::workspace::use_purpose_name(p));
        if (rbasis.cls == RightsClass::UnknownQuarantine && !rbasis.operator_owned) {
            CHECK(cyber::workspace::decide_use(rbasis, p) == RightsDecision::Deny,
                  std::string("unknown non-local rights were not denied for ") +
                      cyber::workspace::use_purpose_name(p));
        }
    }

    /* A missing ledger is provenance NODATA, never a deny: the reason text on
     * the basis cannot change the rights decision. */
    RightsBasis no_ledger = qbasis;
    no_ledger.reason = "NODATA:no-ledger-row";
    for (const UsePurpose p : {UsePurpose::Export, UsePurpose::Publish}) {
        CHECK(cyber::kg::decide_provenance_use(no_ledger, p) == RightsDecision::Allow,
              "missing ledger must be provenance NODATA, not a deny, for a locally-owned work");
    }

    /* Determinism and totality: every purpose x ownership x class has one
     * stable verdict. */
    const RightsClass all_classes[] = {RightsClass::OwnerAuthorized, RightsClass::Permissive,
                                       RightsClass::UnknownQuarantine};
    std::cout << "[MATRIX] operator_owned,purpose,rights_class,decision\n";
    for (const bool owned : {false, true}) {
        for (const UsePurpose p : all_purposes) {
            for (const RightsClass c : all_classes) {
                RightsBasis b;
                b.cls = c;
                b.operator_owned = owned;
                b.owner_authorized = (c == RightsClass::OwnerAuthorized);
                b.third_party_license = (c == RightsClass::Permissive);
                const RightsDecision d1 = cyber::workspace::decide_use(b, p);
                const RightsDecision d2 = cyber::workspace::decide_use(b, p);
                CHECK(d1 == d2, "decision is not deterministic");
                CHECK(d1 == RightsDecision::Allow || d1 == RightsDecision::RequireAuthorization ||
                          d1 == RightsDecision::Deny || d1 == RightsDecision::NoData,
                      "decision outside the enum");
                if (owned) {
                    CHECK(d1 == RightsDecision::Allow,
                          "a locally-owned work must be allowed for every purpose");
                } else if (c == RightsClass::UnknownQuarantine) {
                    CHECK(d1 == RightsDecision::Deny,
                          "unknown non-local rights must be denied for every purpose");
                }
                std::cout << "  " << owned << ","
                          << cyber::workspace::use_purpose_name(p) << ","
                          << cyber::workspace::rights_class_name(c) << ","
                          << cyber::workspace::rights_decision_name(d1) << "\n";
            }
        }
    }
    return true;
}

bool test_real_git_optional() {
    if (std::system("git --version >/dev/null 2>&1") != 0) {
        std::cout << "[SKIP] git not installed; NODATA:no-git path covered by other tests\n";
        return true;
    }
    const fs::path root = make_root("ws_git");
    std::error_code ec;
    fs::create_directories(root / "g", ec);
    write_text(root / "g" / "a.txt", "one\n");
    std::string cmd = "git -C " + (root / "g").string() + " init -q";
    CHECK(std::system(cmd.c_str()) == 0, "git init failed");
    cmd = "git -C " + (root / "g").string() + " add -A";
    CHECK(std::system(cmd.c_str()) == 0, "git add failed");
    cmd = "git -C " + (root / "g").string() +
          " -c user.name=t -c user.email=t@example.invalid commit -q -m one";
    CHECK(std::system(cmd.c_str()) == 0, "git commit one failed");
    write_text(root / "g" / "a.txt", "two\n");
    cmd = "git -C " + (root / "g").string() + " add -A";
    CHECK(std::system(cmd.c_str()) == 0, "git add two failed");
    cmd = "git -C " + (root / "g").string() +
          " -c user.name=t -c user.email=t@example.invalid commit -q -m two";
    CHECK(std::system(cmd.c_str()) == 0, "git commit two failed");

    WorkspaceRegistry reg;
    const ScanLimits limits{};
    const ScanResult s1 = reg.scan(root / "g", limits);
    CHECK(s1.repos.size() == 1, "git repo not discovered");
    CHECK(!s1.repos[0].git_root_commit.empty(), "git root commit is NODATA");
    CHECK(s1.repos[0].git_root_commit.size() == 40, "git root commit is not a full sha");
    const std::string uid = s1.repos[0].repo_uid;
    reg.merge(s1);

    fs::rename(root / "g", root / "g_moved", ec);
    CHECK(!ec, "rename of git repo failed");
    const ScanResult s2 = reg.scan(root / "g_moved", limits);
    CHECK(s2.repos.size() == 1, "moved git repo not discovered");
    CHECK(s2.repos[0].repo_uid == uid, "git repo move changed repo_uid");
    return true;
}

/* Plan 30 M05 / REQ-30-08 (W13 foundation): repo_uid is content identity, so
 * a symlinked path and its real path agree, distinct repos differ, and the uid
 * survives a registry save/reload. */
bool test_repo_uid_symlink_stability() {
    const fs::path root = make_root("ws_uid_stable");
    write_text(root / "real" / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(real)\n");
    write_text(root / "real" / "src" / "main.cpp", "int main() { return 0; }\n");
    write_text(root / "real" / "LICENSE", kMit);

    std::error_code ec;
    fs::create_directory_symlink(root / "real", root / "alias", ec);
    CHECK(!ec, "failed to create the symlinked path");

    WorkspaceRegistry reg_real;
    const ScanResult s_real = reg_real.scan(root / "real", ScanLimits{});
    WorkspaceRegistry reg_alias;
    const ScanResult s_alias = reg_alias.scan(root / "alias", ScanLimits{});
    CHECK(s_real.repos.size() == 1 && s_alias.repos.size() == 1, "repo not discovered");
    const std::string uid = s_real.repos[0].repo_uid;
    CHECK(!uid.empty(), "repo_uid was not minted");
    CHECK(s_alias.repos[0].repo_uid == uid, "symlinked path minted a different repo_uid");
    CHECK(s_real.repos[0].root_path == fs::weakly_canonical(root / "real").string(),
          "root_path is not the weakly-canonical locator");
    CHECK(s_alias.repos[0].root_path == s_real.repos[0].root_path,
          "symlinked scan kept a non-canonical locator");

    /* The same repo reached nested under a parent (rel="real") as when scanned
     * directly (rel="") is one identity: the uid is content, not path shape. */
    WorkspaceRegistry reg_parent;
    const ScanResult s_parent = reg_parent.scan(root, ScanLimits{});
    const RepoEntry* nested = find_by_path(s_parent, root / "real");
    CHECK(nested != nullptr, "nested repo not discovered");
    CHECK(nested->repo_uid == uid, "the same repo nested under a parent minted a different uid");

    /* Two distinct repositories never share a uid. */
    write_text(root / "other" / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(other)\n");
    write_text(root / "other" / "LICENSE", kMit);
    WorkspaceRegistry reg_other;
    const ScanResult s_other = reg_other.scan(root / "other", ScanLimits{});
    CHECK(s_other.repos.size() == 1, "second repo not discovered");
    CHECK(s_other.repos[0].repo_uid != uid, "two distinct repos share one repo_uid");

    /* The uid survives a registry save/reload and an alias rescan. */
    reg_real.merge(s_real);
    const fs::path reg_path = root.parent_path() / (root.filename().string() + "_uid_reg.json");
    const RegistryStatus saved = reg_real.save_checked(reg_path);
    CHECK(saved.ok(), "save_checked failed: " + saved.detail);
    WorkspaceRegistry reloaded;
    const RegistryStatus loaded = reloaded.load_checked(reg_path);
    CHECK(loaded.ok(), "load_checked failed: " + loaded.detail);
    CHECK(reloaded.entries().size() == 1, "registry reload changed the repo count");
    CHECK(reloaded.entries()[0].repo_uid == uid, "repo_uid changed across save/reload");

    const ScanResult s_alias2 = reloaded.scan(root / "alias", ScanLimits{});
    CHECK(s_alias2.repos.size() == 1, "alias rescan lost the repo");
    CHECK(s_alias2.repos[0].repo_uid == uid, "alias rescan with a registry changed repo_uid");
    return true;
}

/* Plan 30 M05 / REQ-30-08: canonical workspace ownership, third-party subtree
 * exclusion, outside quarantine, and the CopyleftGpl obligation - each class
 * proved through a persisted fixture registry. */
bool test_repo_rights_fixture() {
    const fs::path root = make_root("ws_repo_rights");
    const fs::path home = root / "home";
    const fs::path ws = home / "Documents" / "Github";
    const fs::path owned = ws / "owned-repo";
    const fs::path gpl = ws / "gpl-repo";
    const fs::path mit = ws / "mit-repo";
    const fs::path third_node = owned / "node_modules" / "left-pad";
    const fs::path third_vendor = owned / "vendor" / "openssl";
    const fs::path third_git = owned / ".git" / "modules" / "upstream";
    const fs::path outside = root / "outside-thirdparty";

    fs::create_directories(owned);
    write_text(gpl / "LICENSE", kGpl);
    write_text(mit / "LICENSE", kMit);
    fs::create_directories(third_node);
    fs::create_directories(third_vendor);
    fs::create_directories(third_git);
    fs::create_directories(outside);

    using cyber::workspace::classify_repo_rights;
    CHECK(classify_repo_rights(owned, ws) == RepoRightsClass::OperatorOwned,
          "canonical workspace repo is not OperatorOwned");
    CHECK(classify_repo_rights(third_node, ws) == RepoRightsClass::Quarantine,
          "node_modules subtree was treated as operator-owned");
    CHECK(classify_repo_rights(third_vendor, ws) == RepoRightsClass::Quarantine,
          "vendor subtree was treated as operator-owned");
    CHECK(classify_repo_rights(third_git, ws) == RepoRightsClass::Quarantine,
          ".git subtree was treated as operator-owned");
    CHECK(classify_repo_rights(gpl, ws) == RepoRightsClass::CopyleftGpl,
          "GPL marker did not map to CopyleftGpl");
    CHECK(classify_repo_rights(mit, ws) == RepoRightsClass::PermissiveOss,
          "MIT did not map to PermissiveOss");
    CHECK(classify_repo_rights(outside, ws) == RepoRightsClass::Quarantine,
          "unknown outside path was not quarantined");

    /* Quarantine is default-deny through the single rights authority: an
     * unowned unknown-rights basis never allows a purpose. */
    RightsBasis outside_basis;
    outside_basis.cls = RightsClass::UnknownQuarantine;
    outside_basis.operator_owned = false;
    for (const UsePurpose p : {UsePurpose::LocalIndex, UsePurpose::Train, UsePurpose::Export}) {
        CHECK(cyber::workspace::decide_use(outside_basis, p) == RightsDecision::Deny,
              std::string("Quarantine allowed ") + cyber::workspace::use_purpose_name(p));
    }

    std::error_code ec;
    fs::create_directory_symlink(owned, ws / "owned-link", ec);
    CHECK(!ec, "failed to create the classification symlink");
    CHECK(classify_repo_rights(ws / "owned-link", ws) == RepoRightsClass::OperatorOwned,
          "symlinked path was not classified as its real path");

    /* Default overload: $HOME/Documents/Github (or $CYBER_WORKSPACE_ROOT). */
    {
        EnvGuard home_guard("HOME");
        EnvGuard ws_guard("CYBER_WORKSPACE_ROOT");
        home_guard.set(home.string());
        ws_guard.unset();
        CHECK(cyber::workspace::operator_workspace_root() == ws,
              "operator workspace root is not $HOME/Documents/Github");
        CHECK(cyber::workspace::is_operator_workspace_path(owned),
              "owned repo is not an operator workspace path");
        CHECK(!cyber::workspace::is_operator_workspace_path(third_node),
              "third-party subtree counted as an operator workspace path");
        CHECK(!cyber::workspace::is_operator_workspace_path(outside),
              "outside path counted as an operator workspace path");
        CHECK(classify_repo_rights(owned) == RepoRightsClass::OperatorOwned,
              "HOME-based classification missed the owned repo");
        CHECK(classify_repo_rights(outside) == RepoRightsClass::Quarantine,
              "HOME-based classification did not quarantine an outside path");
    }

    struct Row {
        const char*     uid;
        fs::path        path;
        RepoRightsClass repo_rights;
        RightsClass     rights;
    };
    const Row rows[] = {
        {"repo_fixture_owned", owned, RepoRightsClass::OperatorOwned,
         RightsClass::OwnerAuthorized},
        {"repo_fixture_gpl", gpl, RepoRightsClass::CopyleftGpl,
         RightsClass::UnknownQuarantine},
        {"repo_fixture_mit", mit, RepoRightsClass::PermissiveOss, RightsClass::Permissive},
        {"repo_fixture_node", third_node, RepoRightsClass::Quarantine,
         RightsClass::UnknownQuarantine},
        {"repo_fixture_vendor", third_vendor, RepoRightsClass::Quarantine,
         RightsClass::UnknownQuarantine},
        {"repo_fixture_git", third_git, RepoRightsClass::Quarantine,
         RightsClass::UnknownQuarantine},
        {"repo_fixture_outside", outside, RepoRightsClass::Quarantine,
         RightsClass::UnknownQuarantine},
    };
    WorkspaceRegistry reg;
    ScanResult fixture;
    for (const Row& r : rows) {
        RepoEntry e;
        e.repo_uid = r.uid;
        e.root_path = fs::weakly_canonical(r.path).string();
        e.rights = r.rights;
        e.repo_rights = r.repo_rights;
        e.present = true;
        fixture.repos.push_back(std::move(e));
    }
    const RegistryStatus merged = reg.merge_checked(fixture);
    CHECK(merged.ok(), "fixture registry merge failed: " + merged.detail);
    const fs::path fixture_path = root / "rights_fixture_registry.json";
    const RegistryStatus saved = reg.save_checked(fixture_path);
    CHECK(saved.ok(), "fixture registry save failed: " + saved.detail);
    WorkspaceRegistry reloaded;
    const RegistryStatus loaded = reloaded.load_checked(fixture_path);
    CHECK(loaded.ok(), "fixture registry load failed: " + loaded.detail);
    CHECK(reloaded.entries().size() == sizeof(rows) / sizeof(rows[0]),
          "fixture registry count changed across save/load");
    for (const Row& r : rows) {
        const RepoEntry* got = find_by_uid(reloaded.entries(), r.uid);
        CHECK(got != nullptr, std::string("fixture entry lost: ") + r.uid);
        CHECK(got->repo_rights == r.repo_rights,
              std::string("rights class changed for ") + r.uid);
        CHECK(got->rights == r.rights, std::string("licence class changed for ") + r.uid);
        CHECK(got->root_path == fs::weakly_canonical(r.path).string(),
              std::string("locator changed for ") + r.uid);
    }
    return true;
}

/* Registry persistence: exact round-trip, duplicate root binding refused with
 * a typed error, and corruption as typed NODATA - never an empty registry. */
bool test_registry_persistence_typed() {
    const fs::path root = make_root("ws_registry_typed");
    WorkspaceRegistry reg;
    ScanResult fx;
    RepoEntry a;
    a.repo_uid = "repo_typed_aaaaaaaaaaaaaaaaaa";
    a.root_path = (root / "alpha").string();
    a.tree_hash = std::string(64, 'a');
    a.rights = RightsClass::Permissive;
    a.repo_rights = RepoRightsClass::PermissiveOss;
    a.present = true;
    RepoEntry b;
    b.repo_uid = "repo_typed_bbbbbbbbbbbbbbbbbb";
    b.root_path = (root / "beta").string();
    b.tree_hash = std::string(64, 'b');
    b.rights = RightsClass::UnknownQuarantine;
    b.repo_rights = RepoRightsClass::CopyleftGpl;
    b.present = true;
    fx.repos = {a, b};
    const RegistryStatus merged = reg.merge_checked(fx);
    CHECK(merged.ok(), "merge_checked failed: " + merged.detail);

    const fs::path path1 = root / "registry.json";
    const fs::path path2 = root / "registry2.json";
    CHECK(reg.save_checked(path1).ok(), "save_checked failed");
    WorkspaceRegistry loaded;
    CHECK(loaded.load_checked(path1).ok(), "load_checked failed");
    CHECK(loaded.entries().size() == 2, "repo count changed across save/load");
    CHECK(loaded.generation() == reg.generation(), "generation changed across save/load");
    for (const char* uid : {"repo_typed_aaaaaaaaaaaaaaaaaa", "repo_typed_bbbbbbbbbbbbbbbbbb"}) {
        const RepoEntry* x = find_by_uid(reg.entries(), uid);
        const RepoEntry* y = find_by_uid(loaded.entries(), uid);
        CHECK(x != nullptr && y != nullptr, std::string("entry lost: ") + uid);
        CHECK(x->rights == y->rights, std::string("licence class lost: ") + uid);
        CHECK(x->repo_rights == y->repo_rights, std::string("rights class lost: ") + uid);
        CHECK(x->root_path == y->root_path, std::string("locator lost: ") + uid);
    }
    CHECK(loaded.to_canonical_json() == reg.to_canonical_json(),
          "save/load is not exact");
    CHECK(loaded.save(path2), "second save failed");
    CHECK(read_all(path1) == read_all(path2), "re-save is not byte-identical");

    /* Duplicate root binding is refused, and the registry is unchanged. */
    WorkspaceRegistry dup;
    ScanResult dfx;
    RepoEntry d1;
    d1.repo_uid = "repo_dup_one";
    d1.root_path = (root / "same").string();
    d1.present = true;
    RepoEntry d2;
    d2.repo_uid = "repo_dup_two";
    d2.root_path = (root / "same").string();
    d2.present = true;
    dfx.repos = {d1, d2};
    const RegistryStatus dup_status = dup.merge_checked(dfx);
    CHECK(dup_status.code == RegistryStatus::Code::DuplicateRoot,
          "duplicate root binding was not refused");
    CHECK(dup_status.detail.rfind("REFUSED:registry-duplicate-root:", 0) == 0,
          "duplicate root error is not typed");
    CHECK(dup.entries().empty(), "a refused merge mutated the registry");

    /* A duplicate root in a persisted file is refused on load. */
    const fs::path dup_path = root / "duplicate_root.json";
    write_text(dup_path, "{\"schema_version\":1,\"generation\":1,\"repos\":[" +
                             entry_json("repo_file_one", "/tmp/opencode/same_root") + "," +
                             entry_json("repo_file_two", "/tmp/opencode/same_root") +
                             "],\"duplicates\":[]}");
    WorkspaceRegistry dup_file;
    const RegistryStatus dup_load = dup_file.load_checked(dup_path);
    CHECK(dup_load.code == RegistryStatus::Code::DuplicateRoot,
          "duplicate root file was accepted");
    CHECK(dup_file.entries().empty(), "a refused registry was partially loaded");

    /* Corruption is a typed NODATA, never an empty registry. */
    WorkspaceRegistry keep;
    keep.merge(fx);
    const std::string before = keep.to_canonical_json();
    const fs::path corrupt = root / "corrupt.json";
    write_text(corrupt, "{not json");
    const RegistryStatus c1 = keep.load_checked(corrupt);
    CHECK(c1.code == RegistryStatus::Code::CorruptJson, "truncated JSON was not CorruptJson");
    CHECK(c1.detail.rfind("NODATA:registry-corrupt", 0) == 0,
          "corrupt detail is not a NODATA token");
    CHECK(!keep.load(corrupt), "bool load accepted a corrupt registry");
    CHECK(keep.to_canonical_json() == before,
          "a failed load silently replaced the registry");

    const fs::path schema2 = root / "schema2.json";
    write_text(schema2, "{\"schema_version\":2,\"generation\":1,\"repos\":[]}");
    CHECK(keep.load_checked(schema2).code == RegistryStatus::Code::UnsupportedSchema,
          "unknown schema version was not refused");

    const fs::path missing = root / "missing_field.json";
    write_text(missing,
               "{\"schema_version\":1,\"generation\":1,\"repos\":[{\"repo_uid\":\"x\"}]}");
    CHECK(keep.load_checked(missing).code == RegistryStatus::Code::InvalidField,
          "missing field was not InvalidField");

    const fs::path empty = root / "empty.json";
    write_text(empty, "");
    CHECK(keep.load_checked(empty).code == RegistryStatus::Code::CorruptJson,
          "empty file was not CorruptJson");

    /* A genuinely empty registry is still valid: corrupt and empty differ. */
    const fs::path valid_empty = root / "valid_empty.json";
    write_text(valid_empty,
               "{\"schema_version\":1,\"generation\":0,\"repos\":[],\"duplicates\":[]}");
    WorkspaceRegistry empty_reg;
    CHECK(empty_reg.load_checked(valid_empty).ok(), "a valid empty registry was refused");
    CHECK(empty_reg.entries().empty(), "valid empty registry is not empty");
    return true;
}

/* Duplicate repo detection: byte-identical repos are linked as duplicate_of,
 * never double-counted, and a fork becomes a separate identity. */
bool test_duplicate_repo_linking() {
    const fs::path root = make_root("ws_duplicate");
    const fs::path twin_a = root / "Lattice-Wake";
    const fs::path twin_b = root / "4D-pacman";
    write_text(twin_a / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(twin)\n");
    write_text(twin_a / "src" / "twin.cpp", "int twin() { return 42; }\n");
    write_text(twin_a / "LICENSE", kMit);
    std::error_code ec;
    fs::copy(twin_a, twin_b, fs::copy_options::recursive, ec);
    CHECK(!ec, "failed to create the byte-identical twin");

    WorkspaceRegistry reg;
    const ScanResult s = reg.scan(root, ScanLimits{});
    CHECK(s.repos.size() == 1,
          "exact twins were double-counted: " + std::to_string(s.repos.size()));
    CHECK(s.duplicates.size() == 1,
          "exact twin was not linked: " + std::to_string(s.duplicates.size()));
    CHECK(!s.repos[0].tree_hash.empty(), "content hash is NODATA");
    CHECK(s.duplicates[0].duplicate_of == s.repos[0].repo_uid,
          "duplicate link points at an unknown identity");
    CHECK(s.duplicates[0].content_hash == s.repos[0].tree_hash,
          "duplicate link does not carry the shared content hash");
    CHECK(read_all(twin_a / "src" / "twin.cpp") == read_all(twin_b / "src" / "twin.cpp"),
          "the twins are not byte-identical");

    reg.merge(s);
    CHECK(reg.entries().size() == 1, "duplicate was persisted as a second repository");
    CHECK(reg.duplicates().size() == 1, "duplicate link was not persisted");
    const fs::path reg_path = root.parent_path() / (root.filename().string() + "_twin_reg.json");
    CHECK(reg.save_checked(reg_path).ok(), "twin registry save failed");
    WorkspaceRegistry reloaded;
    CHECK(reloaded.load_checked(reg_path).ok(), "twin registry load failed");
    CHECK(reloaded.entries().size() == 1 && reloaded.duplicates().size() == 1,
          "twin registry did not round-trip");

    /* Fork the duplicate: it becomes a second identity, and the stale link is
     * dropped rather than claiming the changed copy is still identical. */
    const fs::path dup_path = fs::path(reloaded.duplicates()[0].root_path);
    write_text(dup_path / "src" / "twin.cpp", "int twin() { return 43; }\n");
    const ScanResult s2 = reg.scan(root, ScanLimits{});
    CHECK(s2.repos.size() == 2, "forked twin was not a second identity");
    CHECK(s2.duplicates.empty(), "forked twin kept a byte-identical link");
    std::set<std::string> uids;
    for (const auto& e : s2.repos) uids.insert(e.repo_uid);
    CHECK(uids.size() == 2, "two distinct repos share one repo_uid");
    reg.merge(s2);
    CHECK(reg.entries().size() == 2, "fork was not merged as a second entry");
    CHECK(reg.duplicates().empty(), "stale duplicate link survived the fork");
    return true;
}

void run(bool ok) {
    if (!ok) {
        /* g_failed already incremented by CHECK */
    }
}

} // namespace

int main() {
    run(test_discovery_identity_rights());
    run(test_sparse_budget());
    run(test_truncation_explicit());
    run(test_copy_without_registry());
    run(test_depth_truncation());
    run(test_rights_classification());
    run(test_use_decisions());
    run(test_real_git_optional());
    run(test_repo_uid_symlink_stability());
    run(test_repo_rights_fixture());
    run(test_registry_persistence_typed());
    run(test_duplicate_repo_linking());

    if (g_failed == 0) {
        std::cout << "[PASS] test_workspace: all groups passed\n";
        return 0;
    }
    std::cout << "[FAIL] test_workspace: " << g_failed << " check(s) failed\n";
    return 1;
}
