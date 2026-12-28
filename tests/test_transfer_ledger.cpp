#include "cyber/transfer_ledger.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/session_bus.hpp"
#include "cyber/universal_memory.hpp"
#include "harness_root.hpp"
#include "scratch_root.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using cyber::kg::AuditResult;
using cyber::kg::LicenseClass;
using cyber::kg::TransferLedger;
using cyber::kg::TransferRow;

namespace {

namespace fs = std::filesystem;

test_support::ScratchRoot g_scratch;
const fs::path kE2E = g_scratch.path() / "cpt" / "e2e";

int failures = 0;
int checks = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++checks;                                                                \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

#define CHECK_EQ(a, b)                                                           \
    do {                                                                         \
        ++checks;                                                                \
        if ((a) != (b)) {                                                        \
            std::fprintf(stderr, "FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #a, #b); \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

template <typename Fn>
bool throws_invalid(Fn&& fn) {
    try {
        fn();
    } catch (const std::invalid_argument&) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

/* Deterministic PRNG for the exactness cross-check. */
uint32_t rng_state = 0x12345678u;

uint32_t next_rand() {
    rng_state = rng_state * 1664525u + 1013904223u;
    return rng_state;
}

/* Naive O(n*m*run) oracle: only used on tiny strings. */
std::size_t naive_lcs(const std::string& a, const std::string& b) {
    std::size_t best = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        for (std::size_t j = 0; j < b.size(); ++j) {
            std::size_t k = 0;
            while (i + k < a.size() && j + k < b.size() && a[i + k] == b[j + k]) ++k;
            best = std::max(best, k);
        }
    }
    return best;
}

/* A source repo under the operator's workspace roots ($HOME) is operator-owned
 * material. An existing directory outside those roots (/tmp) is not.  Both
 * directories are created in main(), so mere existence is not the criterion. */
std::string local_repo_path() {
    const char* home = std::getenv("HOME");
    return std::string(home != nullptr ? home : "") + "/.cache/cyber-harness-b16/local_repo";
}
const std::string kArbitraryRepo = (g_scratch.path() / "b16_transfer_arbitrary_repo").string();

TransferRow make_row(std::string id, std::string verdict = "authorized-copy") {
    TransferRow r;
    r.transfer_id            = std::move(id);
    r.source_repo            = local_repo_path();
    r.source_path            = "crates/kernel/src/lib.rs";
    r.source_commit          = "002081c54e0d0150d43365a865640adec691ce38";
    r.source_license         = "owner-authorized";
    r.source_sha256          = cyber::core::sha256_hex("source bytes");
    r.concept_summary        = "bounded ring buffer";
    r.target_plan            = "plan:20";
    r.target_path            = "src/kg/example.cpp";
    r.operator_authorization = "owner-authorization:evidence/rights/owner-authorization.json#A2.1";
    r.reviewer_plane         = "fortress_mull_verifier";
    r.verdict                = std::move(verdict);
    r.copied_lines           = 12;
    r.longest_copied_run     = 120;
    r.timestamp              = 1765000000;
    r.clearance_sha256       = cyber::kg::compute_clearance_sha256(r);
    return r;
}

/* A row with an explicit source locator and licence class; lengths are zero
 * so the row is about rights/ownership, not copying. */
TransferRow make_source_row(std::string id, std::string source_repo,
                            std::string license, std::string verdict = "promote") {
    TransferRow r = make_row(std::move(id), std::move(verdict));
    r.source_repo     = std::move(source_repo);
    r.source_license  = std::move(license);
    r.copied_lines    = 0;
    r.longest_copied_run = 0;
    r.clearance_sha256 = cyber::kg::compute_clearance_sha256(r);
    return r;
}

std::string home_path() {
    const char* home = std::getenv("HOME");
    return home != nullptr ? std::string(home) : std::string();
}

bool set_home(const std::string& path) {
    return ::setenv("HOME", path.c_str(), 1) == 0;
}

void write_text(const fs::path& path, const std::string& text) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
}

std::string read_all(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

/*
 * CW_30_11 fixture: tests/fixtures/local_vs_thirdparty_repo.json describes repo
 * roots on both sides of the ownership boundary - local operator-owned roots
 * under $HOME/<workspace_subpath>, third-party/vendored subtrees of a local
 * repo, and a root outside $HOME. The case drives the real ownership and
 * repo_uid resolution from it instead of hardcoding one shape. The fixture
 * carries paths only: no repository contents and no secrets.
 */
struct RepoFixture {
    std::string              workspace_subpath = "Documents/Github";
    std::vector<std::string> local_repos{"cpt-repo"};
    std::vector<std::string> third_party_subtrees{"node_modules/left-pad", "vendor/openssl",
                                                 "third_party/zlib", ".git/modules/upstream",
                                                 ".nuget/packages"};
    std::string              outside_of_home{"outside-thirdparty"};
    std::string              repo_uid_prefix{"repo_"};
    std::string              unknown_repo_uid{"repo_00000000000000000000000000"};
};

bool load_repo_fixture(const fs::path& path, RepoFixture* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) return false;
    const cyber::json::Value& root = parsed.value;
    RepoFixture fx;
    if (!cyber::json::read_string(root, "workspace_subpath", &fx.workspace_subpath)) {
        return false;
    }
    if (!cyber::json::read_strings(root, "local_repos", &fx.local_repos)) return false;
    if (!cyber::json::read_strings(root, "third_party_subtrees", &fx.third_party_subtrees)) {
        return false;
    }
    if (!cyber::json::read_string(root, "outside_of_home", &fx.outside_of_home)) return false;
    if (!cyber::json::read_string(root, "repo_uid_prefix", &fx.repo_uid_prefix)) return false;
    if (!cyber::json::read_string(root, "unknown_repo_uid", &fx.unknown_repo_uid)) return false;
    if (fx.workspace_subpath.empty() || fx.local_repos.empty() ||
        fx.third_party_subtrees.empty() || fx.repo_uid_prefix.empty()) {
        return false;
    }
    *out = std::move(fx);
    return true;
}

std::string fixture_path(const std::string& override_path) {
    if (!override_path.empty()) return override_path;
    return test_support::harness_root() + "/tests/fixtures/local_vs_thirdparty_repo.json";
}

/*
 * M05/M08 operator_owned: a canonical repo under the operator's workspace is
 * local; dependency/VCS subtrees and anything outside $HOME are not.  The
 * check is component-wise, so a sibling whose *name* extends the root
 * ("Github-evil" next to "Github") is not mistaken for a child by a string
 * prefix.
 */
void test_operator_owned(const RepoFixture& fx) {
    const std::string home = home_path();
    CHECK(!home.empty());

    const fs::path workspace = fs::path(home) / fx.workspace_subpath;
    CHECK(!fx.local_repos.empty());
    if (fx.local_repos.empty()) return;

    const fs::path canonical_repo = workspace / fx.local_repos.front();
    write_text(canonical_repo / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");

    /* Every fixture-declared local repo is operator-owned: an unknown licence
     * does not quarantine it and audit reports no shipped-unknown violation. */
    for (std::size_t i = 0; i < fx.local_repos.size(); ++i) {
        const fs::path local = workspace / fx.local_repos[i];
        write_text(local / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");
        TransferLedger ledger;
        const auto row = make_source_row("TXN-CPT-OWNED-" + std::to_string(i), local.string(),
                                         "NODATA:no-license-file");
        CHECK(!throws_invalid([&] { ledger.add(row); }));
        CHECK(ledger.get(row.transfer_id).has_value());
        CHECK(cyber::kg::audit(ledger).violations.empty());
    }

    /* Subtrees of the same repo are third-party material, not the operator's
     * own work: unknown rights stay quarantined and are never exported. */
    int subtree_index = 0;
    for (const std::string& sub : fx.third_party_subtrees) {
        const fs::path p = canonical_repo / sub / "pkg";
        fs::create_directories(p);
        TransferLedger ledger;
        const auto row = make_source_row("TXN-CPT-SUB-" + std::to_string(subtree_index++),
                                         p.string(), "NODATA:no-license-file");
        CHECK(throws_invalid([&] { ledger.add(row); }));
        CHECK(!ledger.get(row.transfer_id).has_value());

        /* An explicit quarantine verdict is recordable ... */
        auto quarantined = row;
        quarantined.verdict = "quarantine";
        quarantined.clearance_sha256 = cyber::kg::compute_clearance_sha256(quarantined);
        CHECK(!throws_invalid([&] { ledger.add(quarantined); }));
        CHECK(ledger.get(quarantined.transfer_id).has_value());

        /* ... but a shipped-use import of the same unknown-rights row is a
         * licence cut-wire: the export purpose is denied by audit. */
        auto exported = row;
        exported.transfer_id = row.transfer_id + "-EXP";
        exported.clearance_sha256 = cyber::kg::compute_clearance_sha256(exported);
        ledger.import_row(exported);
        bool export_denied = false;
        for (const auto& v : cyber::kg::audit(ledger).violations) {
            if (v.rfind("CW_TRANSFER_LICENSE_UNKNOWN_SHIPPED:" + exported.transfer_id, 0) == 0) {
                export_denied = true;
            }
        }
        CHECK(export_denied);
    }

    /* Existing directory, but outside $HOME: not operator-owned. */
    {
        const fs::path outside = kE2E / fx.outside_of_home;
        fs::create_directories(outside);
        TransferLedger ledger;
        const auto row = make_source_row("TXN-CPT-OUTSIDE", outside.string(),
                                         "NODATA:no-license-file");
        CHECK(fs::is_directory(outside));
        CHECK(throws_invalid([&] { ledger.add(row); }));
        CHECK(!ledger.get(row.transfer_id).has_value());
    }

    /* Component-wise, not string-prefix: with $HOME = <prefix>/Github a
     * sibling named "Github-evil" shares the string prefix but is not under
     * $HOME.  A starts_with() implementation would accept it. */
    {
        const fs::path prefix      = kE2E / "prefix";
        const fs::path scoped_home = prefix / "Github";
        const fs::path scoped_repo = scoped_home / "repo";
        const fs::path evil        = prefix / "Github-evil";
        fs::create_directories(scoped_repo);
        fs::create_directories(evil);

        const std::string saved_home = home_path();
        CHECK(set_home(scoped_home.string()));

        TransferLedger ok_ledger;
        const auto ok_row = make_source_row("TXN-CPT-SCOPED-OK", scoped_repo.string(),
                                            "NODATA:no-license-file");
        CHECK(!throws_invalid([&] { ok_ledger.add(ok_row); }));
        CHECK(ok_ledger.get(ok_row.transfer_id).has_value());

        TransferLedger evil_ledger;
        const auto evil_row = make_source_row("TXN-CPT-SCOPED-EVIL", evil.string(),
                                              "NODATA:no-license-file");
        CHECK(evil.string().rfind(scoped_home.string(), 0) == 0);
        CHECK(throws_invalid([&] { evil_ledger.add(evil_row); }));
        CHECK(!evil_ledger.get(evil_row.transfer_id).has_value());

        CHECK(set_home(saved_home));
    }
}

/*
 * M05/M08 source_is_local(repo_uid): a registered workspace id resolves
 * through WorkspaceRegistry to its root, so a local repo is never
 * UnknownQuarantine.  The negative control is the old is_directory-only path,
 * which cannot resolve a uid at all.
 */
void test_repo_uid_resolution(const RepoFixture& fx) {
    const std::string home = home_path();
    const fs::path workspace_root = fs::path(home) / fx.workspace_subpath;
    CHECK(!fx.local_repos.empty());
    if (fx.local_repos.empty()) return;
    const fs::path canonical_repo = workspace_root / fx.local_repos.front();
    write_text(canonical_repo / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");

    cyber::workspace::WorkspaceRegistry reg;
    const cyber::workspace::ScanResult scan =
        reg.scan(workspace_root, cyber::workspace::ScanLimits{});
    CHECK(!scan.repos.empty());

    const fs::path canonical_abs = fs::weakly_canonical(canonical_repo);
    const cyber::workspace::RepoEntry* entry = nullptr;
    for (const auto& e : scan.repos) {
        if (e.root_path == canonical_abs.string()) entry = &e;
    }
    CHECK(entry != nullptr);
    if (entry == nullptr) return;

    const std::string uid = entry->repo_uid;
    CHECK(uid.rfind(fx.repo_uid_prefix, 0) == 0);
    CHECK(entry->present);

    reg.merge(scan);
    const fs::path registry_path = kE2E / "workspace_registry.json";
    CHECK(reg.save(registry_path));
    CHECK(::setenv("CYBER_WORKSPACE_REGISTRY", registry_path.c_str(), 1) == 0);
    CHECK(::setenv("CYBER_WORKSPACE_ROOT", workspace_root.c_str(), 1) == 0);

    /* Negative control: the pre-fix path (fs::is_directory only) returns false
     * for a uid, so the rights basis stays UnknownQuarantine and is denied. */
    CHECK(!fs::is_directory(uid));
    cyber::workspace::RightsBasis old_way;
    old_way.cls            = cyber::workspace::RightsClass::UnknownQuarantine;
    old_way.operator_owned = fs::is_directory(uid);
    CHECK(!old_way.operator_owned);
    CHECK(cyber::kg::decide_provenance_use(old_way, cyber::workspace::UsePurpose::Transfer) ==
          cyber::workspace::RightsDecision::Deny);

    /* The uid resolves through the registry: local, allowed, no cut-wire. */
    {
        TransferLedger ledger;
        const auto row = make_source_row("TXN-CPT-UID", uid, "NODATA:no-license-file");
        CHECK(!throws_invalid([&] { ledger.add(row); }));
        CHECK(ledger.get(row.transfer_id).has_value());
        CHECK(cyber::kg::audit(ledger).violations.empty());
    }

    /* An unknown uid is still quarantined: shipped use is refused, an explicit
     * quarantine verdict is recorded. */
    {
        TransferLedger ledger;
        const auto row = make_source_row("TXN-CPT-UID-UNKNOWN", fx.unknown_repo_uid,
                                         "NODATA:no-license-file");
        CHECK(throws_invalid([&] { ledger.add(row); }));
        CHECK(!ledger.get(row.transfer_id).has_value());

        auto quarantined = row;
        quarantined.verdict = "quarantine";
        quarantined.clearance_sha256 = cyber::kg::compute_clearance_sha256(quarantined);
        CHECK(!throws_invalid([&] { ledger.add(quarantined); }));
        CHECK(ledger.get(quarantined.transfer_id).has_value());
    }

    ::unsetenv("CYBER_WORKSPACE_REGISTRY");
    ::unsetenv("CYBER_WORKSPACE_ROOT");
}

/*
 * REQ-30-08: source_is_local(repo_uid) resolves the uid through the
 * WorkspaceRegistry instead of treating it as a filesystem path.  A registry
 * fixture (written with the canonical writer, loaded through the documented
 * env override) proves both directions: a canonical repo under the operator's
 * workspace is operator-owned, while a third-party subtree of that same repo
 * (node_modules/vendor/.git/...) stays quarantined even though its path is
 * under $HOME; a root outside $HOME is not owned either.
 */
void test_repo_uid_fixture_registry(const RepoFixture& fx) {
    const std::string home = home_path();
    CHECK(!home.empty());
    CHECK(!fx.local_repos.empty());
    CHECK(!fx.third_party_subtrees.empty());
    if (home.empty() || fx.local_repos.empty() || fx.third_party_subtrees.empty()) return;

    const fs::path workspace      = fs::path(home) / fx.workspace_subpath;
    const fs::path canonical_repo = workspace / fx.local_repos.front();
    const fs::path third_party    = canonical_repo / fx.third_party_subtrees.front() / "pkg";
    const fs::path outside        = kE2E / fx.outside_of_home;
    write_text(canonical_repo / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");
    fs::create_directories(third_party);
    fs::create_directories(outside);

    const std::string uid_local = fx.repo_uid_prefix + "fixturelocal";
    const std::string uid_third = fx.repo_uid_prefix + "fixturethirdparty";
    const std::string uid_out   = fx.repo_uid_prefix + "fixtureoutside";
    const std::string uid_rough = fx.repo_uid_prefix + "fixtureroughpath";

    cyber::workspace::WorkspaceRegistry reg;
    cyber::workspace::ScanResult scan;
    const auto add_entry = [&scan](const std::string& uid, const fs::path& root) {
        cyber::workspace::RepoEntry e;
        e.repo_uid  = uid;
        e.root_path = fs::weakly_canonical(root).string();
        e.rights    = cyber::workspace::RightsClass::UnknownQuarantine;
        e.privacy   = cyber::workspace::PrivacyClass::LocalOnly;
        e.present   = true;
        scan.repos.push_back(std::move(e));
    };
    add_entry(uid_local, canonical_repo);
    add_entry(uid_third, third_party);
    add_entry(uid_out, outside);
    /* A uid whose registered root is recorded lexically, not canonically:
     * the repo_uid path must resolve it and canonicalize before deciding
     * $HOME containment. */
    {
        cyber::workspace::RepoEntry rough;
        rough.repo_uid  = uid_rough;
        rough.root_path = (canonical_repo / "." / "not-yet" / "..").string();
        rough.rights    = cyber::workspace::RightsClass::UnknownQuarantine;
        rough.privacy   = cyber::workspace::PrivacyClass::LocalOnly;
        rough.present   = true;
        scan.repos.push_back(std::move(rough));
    }
    reg.merge(scan);

    const fs::path registry_path = kE2E / "fixture_registry.json";
    CHECK(reg.save(registry_path));
    CHECK(::setenv("CYBER_WORKSPACE_REGISTRY", registry_path.c_str(), 1) == 0);

    /* Both roots really are under $HOME: the third-party subtree is refused by
     * the component exclusion, not merely by a path outside the workspace. */
    const std::string canon_home = fs::weakly_canonical(fs::path(home)).string();
    CHECK(fs::weakly_canonical(canonical_repo).string().rfind(canon_home, 0) == 0);
    CHECK(fs::weakly_canonical(third_party).string().rfind(canon_home, 0) == 0);

    /* Negative control: the pre-fix is_directory-only treatment cannot resolve
     * a repo_uid at all, so the old path would quarantine the local repo. */
    CHECK(!fs::is_directory(uid_local));

    /* Positive direction: the canonical repo_uid is operator-owned, so an
     * unknown licence is still usable locally and no cut-wire trips. */
    {
        TransferLedger ledger;
        const auto row = make_source_row("TXN-UID-FX-LOCAL", uid_local, "NODATA:no-license-file");
        CHECK(!throws_invalid([&] { ledger.add(row); }));
        CHECK(ledger.get(row.transfer_id).has_value());
        CHECK(cyber::kg::audit(ledger).violations.empty());
    }

    /* The uid resolves to a lexically non-canonical root that still lies under
     * $HOME: it is local, proving the repo_uid path canonicalizes the
     * registered root instead of trusting the raw string. */
    {
        TransferLedger ledger;
        const auto row = make_source_row("TXN-UID-FX-ROUGH", uid_rough, "NODATA:no-license-file");
        CHECK(!throws_invalid([&] { ledger.add(row); }));
        CHECK(ledger.get(row.transfer_id).has_value());
    }

    /* Negative direction: the third-party subtree uid of the same local repo
     * stays under the quarantine boundary. */
    {
        TransferLedger ledger;
        const auto row = make_source_row("TXN-UID-FX-THIRD", uid_third, "NODATA:no-license-file");
        CHECK(throws_invalid([&] { ledger.add(row); }));
        CHECK(!ledger.get(row.transfer_id).has_value());

        auto quarantined = row;
        quarantined.verdict = "quarantine";
        quarantined.clearance_sha256 = cyber::kg::compute_clearance_sha256(quarantined);
        CHECK(!throws_invalid([&] { ledger.add(quarantined); }));
        CHECK(ledger.get(quarantined.transfer_id).has_value());

        auto exported = row;
        exported.transfer_id = row.transfer_id + "-EXP";
        exported.clearance_sha256 = cyber::kg::compute_clearance_sha256(exported);
        ledger.import_row(exported);
        bool export_denied = false;
        for (const auto& v : cyber::kg::audit(ledger).violations) {
            if (v.rfind("CW_TRANSFER_LICENSE_UNKNOWN_SHIPPED:" + exported.transfer_id, 0) == 0) {
                export_denied = true;
            }
        }
        CHECK(export_denied);
    }

    /* A registered root outside $HOME is present but not operator-owned. */
    {
        TransferLedger ledger;
        const auto row = make_source_row("TXN-UID-FX-OUTSIDE", uid_out, "NODATA:no-license-file");
        CHECK(throws_invalid([&] { ledger.add(row); }));
    }

    ::unsetenv("CYBER_WORKSPACE_REGISTRY");
}

void test_license_classification() {
    CHECK(cyber::kg::classify_license("") == LicenseClass::UnknownQuarantine);

    CHECK(cyber::kg::classify_license(
              "MIT License\n\nCopyright (c) 2026\n\nPermission is hereby granted, free of "
              "charge, to any person obtaining a copy of this software...") ==
          LicenseClass::Permissive);

    CHECK(cyber::kg::classify_license("Apache License\nVersion 2.0, January 2004") ==
          LicenseClass::Permissive);

    CHECK(cyber::kg::classify_license(
              "BSD 3-Clause License\n\nRedistribution and use in source and binary forms, "
              "with or without modification, are permitted...") == LicenseClass::Permissive);

    CHECK(cyber::kg::classify_license(
              "ISC License\n\nPermission to use, copy, modify, and/or distribute this "
              "software for any purpose...") == LicenseClass::Permissive);

    CHECK(cyber::kg::classify_license("SPDX-License-Identifier: MIT") ==
          LicenseClass::Permissive);

    CHECK(cyber::kg::classify_license(
              "TESSERA-NX Clean-Room Reference Implementation\nAll rights reserved.\nNo "
              "license to redistribute or commercialize is granted.") ==
          LicenseClass::UnknownQuarantine);

    CHECK(cyber::kg::classify_license(
              "OWNER-AUTHORIZATION: the owner authorizes transfer of crates/ and benches/ "
              "into cyber-harness under the named scope.") == LicenseClass::OwnerAuthorized);

    /* package.json with a licence field but no licence text is not permission */
    CHECK(cyber::kg::classify_license("{\"private\": true, \"license\": \"MIT\"}") ==
          LicenseClass::UnknownQuarantine);

    CHECK(cyber::kg::classify_license("This directory contains vendored third-party code.") ==
          LicenseClass::ThirdParty);
}

void test_longest_run() {
    /* A 40-char run is detected exactly; 39 is not. */
    const std::string run40 = "0123456789abcdefghijklmnopqrstuvwxyz!@#$";
    CHECK_EQ(run40.size(), std::size_t{40});

    const std::string source   = "<<" + run40 + ">>";
    const std::string target39 = "{{" + run40.substr(0, 39) + "}}";
    const std::string target40 = "{{" + run40 + "}}";

    CHECK_EQ(cyber::kg::longest_copied_run(source, target39), std::size_t{39});
    CHECK_EQ(cyber::kg::longest_copied_run(source, target40), std::size_t{40});
    CHECK(cyber::kg::longest_copied_run(source, target39) <
          cyber::kg::kMaxUnlicensedCopiedRun);
    CHECK(cyber::kg::longest_copied_run(source, target40) >=
          cyber::kg::kMaxUnlicensedCopiedRun);

    /* Empty inputs and full equality. */
    CHECK_EQ(cyber::kg::longest_copied_run("", "abc"), std::size_t{0});
    CHECK_EQ(cyber::kg::longest_copied_run("abc", ""), std::size_t{0});
    CHECK_EQ(cyber::kg::longest_copied_run("abc", "abc"), std::size_t{3});

    /* Overlapping repeats: the run is bounded by the shorter side (6). */
    CHECK_EQ(cyber::kg::longest_copied_run("ababab", "abababab"), std::size_t{6});

    /*
     * No whitespace normalisation: only exact bytes match. Extra spaces break
     * the run, so "int x = 1;" vs "int  x  =  1;" shares just "int " (4).
     */
    CHECK_EQ(cyber::kg::longest_copied_run("int x = 1;", "int  x  =  1;"), std::size_t{4});

    /* Cross-check the suffix automaton against the naive oracle. */
    const char alphabet[] = "abc";
    for (int iter = 0; iter < 300; ++iter) {
        const std::size_t la = next_rand() % 25;
        const std::size_t lb = next_rand() % 25;
        std::string a;
        std::string b;
        for (std::size_t i = 0; i < la; ++i) {
            a.push_back(alphabet[next_rand() % 3]);
        }
        for (std::size_t i = 0; i < lb; ++i) {
            b.push_back(alphabet[next_rand() % 3]);
        }
        CHECK_EQ(cyber::kg::longest_copied_run(a, b), naive_lcs(a, b));
    }
}

void test_add_gates_and_roundtrip() {
    {
        TransferLedger ledger;
        const auto row = make_row("TXN-0000000000000001");
        ledger.add(row);

        const auto got = ledger.get(row.transfer_id);
        CHECK(got.has_value());
        CHECK_EQ(got->source_commit, row.source_commit);
        CHECK_EQ(got->clearance_sha256, row.clearance_sha256);
        CHECK_EQ(ledger.all().size(), std::size_t{1});

        /* Duplicate id is refused. */
        CHECK(throws_invalid([&] { ledger.add(row); }));
        CHECK(throws_invalid([&] { ledger.import_row(row); }));
    }

    /* authorized-copy without a real source commit */
    {
        TransferLedger ledger;
        auto row = make_row("TXN-0000000000000002");
        row.source_commit = "NODATA:no-git";
        row.clearance_sha256 = cyber::kg::compute_clearance_sha256(row);
        CHECK(throws_invalid([&] { ledger.add(row); }));
    }

    /* operator authorization is provenance, not a gate: a NODATA value is
     * recorded on the row and the use is not refused. */
    {
        TransferLedger ledger;
        auto row = make_row("TXN-0000000000000003");
        row.operator_authorization = "NODATA:no-ledger-row";
        row.clearance_sha256 = cyber::kg::compute_clearance_sha256(row);
        ledger.add(row);
        const auto got = ledger.get(row.transfer_id);
        CHECK(got.has_value());
        CHECK_EQ(got->operator_authorization, std::string("NODATA:no-ledger-row"));
    }

    /* Rights locality: only a source under the operator's workspace roots
     * ($HOME) is operator-owned; an existing /tmp directory is not. */
    {
        TransferLedger ledger;
        CHECK(std::filesystem::is_directory(kArbitraryRepo));

        auto local = make_row("TXN-0000000000000004", "promote");
        local.source_license = "NODATA:no-license-file";
        local.copied_lines = 0;
        local.longest_copied_run = 0;
        local.clearance_sha256 = cyber::kg::compute_clearance_sha256(local);
        ledger.add(local);
        const auto local_got = ledger.get(local.transfer_id);
        CHECK(local_got.has_value());
        /* Provenance is still recorded verbatim on the row and in the receipt. */
        CHECK(local_got.has_value() &&
              local_got->source_license == std::string("NODATA:no-license-file"));
        CHECK(local_got.has_value() &&
              cyber::kg::receipt_transfer_block(*local_got)
                      .find("\"source_license\":\"NODATA:no-license-file\"") !=
                  std::string::npos);

        /* The /tmp source exists as a directory, but it is not operator-owned:
         * unknown rights stay DENY for the transfer purpose. */
        auto arbitrary = make_row("TXN-0000000000000005", "promote");
        arbitrary.source_repo = kArbitraryRepo;
        arbitrary.source_license = "NODATA:no-license-file";
        arbitrary.copied_lines = 0;
        arbitrary.longest_copied_run = 0;
        arbitrary.clearance_sha256 = cyber::kg::compute_clearance_sha256(arbitrary);
        CHECK(throws_invalid([&] { ledger.add(arbitrary); }));

        /* The same non-local row is legal as quarantine. */
        arbitrary.verdict = "quarantine";
        arbitrary.clearance_sha256 = cyber::kg::compute_clearance_sha256(arbitrary);
        ledger.add(arbitrary);
        CHECK(ledger.get(arbitrary.transfer_id).has_value());

        /* Export: an imported shipped-use row from /tmp with unknown rights is a
         * licence cut-wire violation. */
        auto exported = make_row("TXN-0000000000000006", "promote");
        exported.source_repo = kArbitraryRepo;
        exported.source_license = "NODATA:no-license-file";
        exported.copied_lines = 0;
        exported.longest_copied_run = 0;
        exported.clearance_sha256 = cyber::kg::compute_clearance_sha256(exported);
        ledger.import_row(exported);
        bool export_denied = false;
        for (const auto& v : cyber::kg::audit(ledger).violations) {
            if (v.rfind("CW_TRANSFER_LICENSE_UNKNOWN_SHIPPED:" + exported.transfer_id, 0) == 0) {
                export_denied = true;
            }
        }
        CHECK(export_denied);

        /* Export/train matrix over the same basis the ledger derives. Locality
         * of the two paths is established by the add() gate above. */
        cyber::workspace::RightsBasis owned_unknown;
        owned_unknown.cls = cyber::workspace::RightsClass::UnknownQuarantine;
        owned_unknown.operator_owned = true;
        cyber::workspace::RightsBasis foreign_unknown;
        foreign_unknown.cls = cyber::workspace::RightsClass::UnknownQuarantine;
        foreign_unknown.operator_owned = false;
        using cyber::workspace::RightsDecision;
        using cyber::workspace::UsePurpose;
        CHECK(cyber::kg::decide_provenance_use(owned_unknown, UsePurpose::Export) ==
              RightsDecision::Allow);
        CHECK(cyber::kg::decide_provenance_use(owned_unknown, UsePurpose::Train) ==
              RightsDecision::Allow);
        CHECK(cyber::kg::decide_provenance_use(foreign_unknown, UsePurpose::Export) ==
              RightsDecision::Deny);
        CHECK(cyber::kg::decide_provenance_use(foreign_unknown, UsePurpose::Train) ==
              RightsDecision::Deny);
    }

    /* third-party path claimed as owner-authored */
    {
        TransferLedger ledger;
        auto row = make_row("TXN-0000000000000005");
        row.source_path = "node_modules/left-pad/index.js";
        row.source_license = "owner-authorized";
        row.clearance_sha256 = cyber::kg::compute_clearance_sha256(row);
        CHECK(throws_invalid([&] { ledger.add(row); }));
    }

    /* SQLite persistence across reopen. */
    {
        const std::string path = (g_scratch.path() / "b16_transfer_ledger.sqlite").string();
        std::remove(path.c_str());
        std::remove((path + "-wal").c_str());
        std::remove((path + "-shm").c_str());
        {
            TransferLedger ledger(path);
            ledger.add(make_row("TXN-00000000000000aa"));
        }
        {
            TransferLedger ledger(path);
            CHECK(ledger.get("TXN-00000000000000aa").has_value());
        }
        std::remove(path.c_str());
        std::remove((path + "-wal").c_str());
        std::remove((path + "-shm").c_str());
    }
}

void test_canonical_and_receipt() {
    TransferLedger a;
    TransferLedger b;
    TransferLedger c;

    auto r1 = make_row("TXN-0000000000000001");
    auto r2 = make_row("TXN-0000000000000002");
    r2.source_sha256 = cyber::core::sha256_hex("different source bytes");
    r2.clearance_sha256 = cyber::kg::compute_clearance_sha256(r2);

    a.add(r1);
    a.add(r2);
    b.add(r2);
    b.add(r1);
    c.add(r1);

    /* Insertion order does not change the canonical bytes or the digest. */
    CHECK_EQ(a.to_canonical_json(), b.to_canonical_json());
    CHECK_EQ(a.sha256_hex(), b.sha256_hex());
    CHECK(a.sha256_hex() != c.sha256_hex());
    CHECK_EQ(a.sha256_hex().size(), std::size_t{64});

    const std::string block = cyber::kg::receipt_transfer_block(r1);
    CHECK_EQ(block, cyber::kg::receipt_transfer_block(r1));
    CHECK(!block.empty());
    CHECK_EQ(block.front(), '{');
    CHECK_EQ(block.back(), '}');
    CHECK(block.find(": ") == std::string::npos);
    CHECK(block.find("\"transfer_id\":\"TXN-0000000000000001\"") != std::string::npos);
    CHECK(block.find("\"rights_class\":\"RIGHTS:operator-owned\"") != std::string::npos);
    CHECK(block.find("\"tost_verdict\":\"NODATA:unbuilt\"") != std::string::npos);
    CHECK(block.find("\"verdict\":\"authorized-copy\"") != std::string::npos);

    auto permissive = r1;
    permissive.source_license = "MIT";
    CHECK(cyber::kg::receipt_transfer_block(permissive).find(
              "\"rights_class\":\"RIGHTS:permissive\"") != std::string::npos);
}

void test_audit() {
    /* A clean row produces no violations. */
    {
        TransferLedger clean;
        clean.add(make_row("TXN-0000000000000200"));
        CHECK(cyber::kg::audit(clean).violations.empty());
    }

    TransferLedger ledger;

    /* 1: >=40-char run on a row that is not an authorized copy. */
    auto v1 = make_row("TXN-0000000000000101", "clean-room-only");
    v1.copied_lines = 1;
    v1.longest_copied_run = 40;
    v1.clearance_sha256 = cyber::kg::compute_clearance_sha256(v1);
    ledger.import_row(v1);

    /* 2: authorized-copy with no operator authorization is NOT a violation:
     * authorization is provenance, not a gate. */
    auto v2 = make_row("TXN-0000000000000102");
    v2.operator_authorization = "NODATA:no-ledger-row";
    v2.copied_lines = 0;
    v2.longest_copied_run = 0;
    v2.clearance_sha256 = cyber::kg::compute_clearance_sha256(v2);
    ledger.import_row(v2);

    /* 3: unknown licence shipped from a source that is not locally owned. */
    auto v3 = make_row("TXN-0000000000000103", "promote");
    v3.source_repo = "/nonexistent/remote/repo";
    v3.source_license = "NODATA:no-license-file";
    v3.copied_lines = 0;
    v3.longest_copied_run = 0;
    v3.clearance_sha256 = cyber::kg::compute_clearance_sha256(v3);
    ledger.import_row(v3);

    /* 4: copied transfer without a source commit. */
    auto v4 = make_row("TXN-0000000000000104", "promote");
    v4.source_license = "MIT";
    v4.source_commit = "NODATA:no-git";
    v4.copied_lines = 5;
    v4.longest_copied_run = 5;
    v4.clearance_sha256 = cyber::kg::compute_clearance_sha256(v4);
    ledger.import_row(v4);

    /* 5: clearance hash does not recompute from the row. */
    auto v5 = make_row("TXN-0000000000000105", "promote");
    v5.source_license = "MIT";
    v5.copied_lines = 0;
    v5.longest_copied_run = 0;
    v5.clearance_sha256 = "deadbeef";
    ledger.import_row(v5);

    const AuditResult result = cyber::kg::audit(ledger);
    CHECK_EQ(result.violations.size(), std::size_t{4});

    const auto has_code = [&result](std::string_view code) {
        for (const auto& v : result.violations) {
            if (v.rfind(code, 0) == 0) return true;
        }
        return false;
    };
    CHECK(has_code("CW_TRANSFER_COPY_40CHAR_NO_ROW"));
    CHECK(!has_code("CW_TRANSFER_ROW_NO_AUTH"));
    CHECK(has_code("CW_TRANSFER_LICENSE_UNKNOWN_SHIPPED"));
    CHECK(has_code("CW_TRANSFER_NO_COMMIT"));
    CHECK(has_code("CW_TRANSFER_RECEIPT_MISMATCH"));
}

/* ---------------------------------------------------------------------------
 * CW_TRANSFER_VENDORED_AS_OWNED: a vendored/third-party locator can never be
 * claimed as owner-authored; the refusal and the receipt are typed RED.
 * ------------------------------------------------------------------------- */

void test_vendored_as_owned() {
    /* Writer gate: vendored source path + owner-authorized licence. */
    {
        TransferLedger ledger;
        auto row = make_row("TXN-VENDORED-PATH");
        row.source_path = "node_modules/left-pad/index.js";
        row.source_license = "owner-authorized";
        row.clearance_sha256 = cyber::kg::compute_clearance_sha256(row);

        bool typed = false;
        try {
            ledger.add(row);
        } catch (const std::invalid_argument& e) {
            typed = std::string(e.what()).find("RED:vendored-as-owned") != std::string::npos;
        }
        CHECK(typed);
        CHECK(!ledger.get(row.transfer_id).has_value());

        /* The receipt does not repeat the owner claim: it carries the RED. */
        CHECK_EQ(std::string(cyber::kg::rights_receipt_name(row)),
                 std::string("RED:vendored-as-owned"));
        CHECK(cyber::kg::receipt_transfer_block(row).find(
                  "\"rights_class\":\"RED:vendored-as-owned\"") != std::string::npos);
    }

    /* The vendored *repo root* is caught too, not only a file path. */
    {
        TransferLedger ledger;
        auto row = make_row("TXN-VENDORED-REPO");
        row.source_repo = (fs::path(home_path()) / "third_party" / "zlib").string();
        row.source_path = "src/zlib.c";
        row.source_license = "owner-authorized";
        row.clearance_sha256 = cyber::kg::compute_clearance_sha256(row);
        CHECK(throws_invalid([&] { ledger.add(row); }));
        CHECK(!ledger.get(row.transfer_id).has_value());
    }

    /* Imported rows bypass the writer gate; audit is the typed backstop. */
    {
        TransferLedger ledger;
        auto row = make_row("TXN-VENDORED-IMPORTED");
        row.source_path = "vendor/openssl/crypto.c";
        row.source_license = "owner-authorized";
        row.clearance_sha256 = cyber::kg::compute_clearance_sha256(row);
        ledger.import_row(row);

        bool flagged = false;
        for (const auto& v : cyber::kg::audit(ledger).violations) {
            if (v.rfind("CW_TRANSFER_VENDORED_AS_OWNED:TXN-VENDORED-IMPORTED:"
                        "RED:vendored-as-owned", 0) == 0) {
                flagged = true;
            }
        }
        CHECK(flagged);
    }

    /* Negative control: permissively licensed vendored code is not an owner
     * claim, is recordable and is not flagged. */
    {
        TransferLedger ledger;
        auto row = make_row("TXN-VENDORED-MIT");
        row.source_path = "vendor/openssl/crypto.c";
        row.source_license = "MIT";
        row.operator_authorization = "NODATA:vendor-license";
        row.clearance_sha256 = cyber::kg::compute_clearance_sha256(row);
        CHECK(!throws_invalid([&] { ledger.add(row); }));
        CHECK(cyber::kg::audit(ledger).violations.empty());
        CHECK_EQ(std::string(cyber::kg::rights_receipt_name(row)),
                 std::string("RIGHTS:permissive"));
    }

    /* Unknown rights on a source outside the operator's roots are labelled
     * RED:RIGHTS_UNKNOWN in the receipt (the quarantine boundary). */
    {
        auto row = make_row("TXN-RIGHTS-UNKNOWN");
        row.source_repo = kArbitraryRepo;
        row.source_license = "NODATA:no-license-file";
        row.copied_lines = 0;
        row.longest_copied_run = 0;
        row.clearance_sha256 = cyber::kg::compute_clearance_sha256(row);
        CHECK_EQ(std::string(cyber::kg::rights_receipt_name(row)),
                 std::string("RED:RIGHTS_UNKNOWN"));
    }
}

/* ---------------------------------------------------------------------------
 * W10 P3: verified-only cross-project transfer with transfer_ledger provenance
 * ------------------------------------------------------------------------- */

std::optional<cyber::umem::SolvedUnit> find_unit(const cyber::umem::UniversalMemory& memory,
                                                 const std::string& id) {
    for (const auto& u : memory.recall("", std::numeric_limits<std::size_t>::max())) {
        if (u.id == id) return u;
    }
    return std::nullopt;
}

std::vector<cyber::umem::SolvedUnit> project_units(
        const cyber::umem::UniversalMemory& memory, const std::string& project) {
    std::vector<cyber::umem::SolvedUnit> out;
    for (const auto& u : memory.recall("", std::numeric_limits<std::size_t>::max())) {
        if (u.project == project) out.push_back(u);
    }
    return out;
}

struct TransferStats {
    std::size_t verified_units       = 0;
    std::size_t transferred         = 0;
    std::size_t skipped_not_verified = 0;
    std::size_t received_verified   = 0;
    bool        absorbed            = false;
};

/*
 * The W10 P3 transfer contract, exercised over the real stores:
 *   - only UnitState::Verified units of the source project are eligible
 *     (Candidate is skipped; Quarantined is never recalled at all);
 *   - each transfer publishes one SessionBus finding naming both projects and
 *     the unit SHA, and records one transfer_ledger provenance row;
 *   - the target project absorbs exactly those findings through
 *     SessionBus::absorb_into(UniversalMemory).
 */
TransferStats transfer_verified_units(cyber::umem::UniversalMemory& memory,
                                      cyber::bus::SessionBus& bus,
                                      TransferLedger& provenance_ledger,
                                      const std::string& source_project,
                                      const std::string& target_project,
                                      const std::string& source_root) {
    TransferStats stats;
    struct Sent {
        std::string finding_id;
        std::string target_evidence;
    };
    std::vector<Sent> sent;
    const auto units = memory.recall("", std::numeric_limits<std::size_t>::max());
    for (const auto& unit : units) {
        if (unit.project != source_project) continue;
        if (unit.state != cyber::umem::UnitState::Verified) {
            ++stats.skipped_not_verified;
            continue;
        }
        ++stats.verified_units;

        const std::string transfer_id = "TXN-W10P3-" + unit.id.substr(0, 16);
        if (provenance_ledger.get(transfer_id).has_value()) continue;

        cyber::bus::Finding finding;
        finding.session  = "w10-p3-transfer";
        finding.project  = target_project;
        finding.topic    = "transfer:" + source_project + "->" + target_project;
        finding.text     = unit.problem + " || " + unit.approach;
        finding.evidence = "source_project=" + source_project +
                           " target_project=" + target_project +
                           " unit_id=" + unit.id + " unit_sha256=" + unit.sha256;
        finding.kind = cyber::bus::FindingKind::Discovery;
        finding.tags = {"transfer", "unit:" + unit.id, "sha256:" + unit.sha256};

        std::string err;
        const std::string finding_id = bus.publish(finding, err);
        if (finding_id.empty()) continue;

        TransferRow row;
        row.transfer_id            = transfer_id;
        row.source_repo            = source_root;
        row.source_path            = "units/" + unit.id;
        row.source_commit          = unit.id.substr(0, 40);
        row.source_license         = "owner-authorized";
        row.source_sha256          = unit.sha256;
        row.concept_summary        = "W10 P3 verified transfer " + source_project +
                                     " -> " + target_project;
        row.target_plan            = "plan:30";
        row.target_path            = target_project + "/units/" + unit.id;
        row.operator_authorization = "owner-authorization:W10-P3:verified-only";
        row.reviewer_plane         = "independent_verify";
        row.verdict                = "authorized-copy";
        row.copied_lines           = 0;
        row.longest_copied_run     = 0;
        row.timestamp              = 1765000000;
        row.clearance_sha256       = cyber::kg::compute_clearance_sha256(row);
        provenance_ledger.add(row);
        sent.push_back({finding_id,
                        "transferred:" + source_project + "->" + target_project +
                            " unit_sha256=" + unit.sha256 + " " + unit.evidence});
        ++stats.transferred;
    }

    std::string err;
    stats.absorbed = bus.absorb_into(memory, target_project, err);
    if (!stats.absorbed) return stats;

    /* The receiving side re-promotes each absorbed unit with the transferred
     * provenance: the target holds the unit as Verified, not as a bare
     * Candidate. */
    for (const Sent& s : sent) {
        for (const auto& u : memory.recall("", std::numeric_limits<std::size_t>::max())) {
            if (u.project != target_project) continue;
            if (u.evidence.find("bus:" + s.finding_id) == std::string::npos) continue;
            std::string perr;
            if (memory.promote(u.id, s.target_evidence, perr)) ++stats.received_verified;
        }
    }
    return stats;
}

void test_w10_p3_verified_transfer() {
    const fs::path root = kE2E / "w10p3";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open((root / "umem.sqlite").string(), err));
    cyber::bus::SessionBus bus;
    CHECK(bus.open((root / "bus.sqlite").string(), err));

    const std::string source_project = "proj-alpha";
    const std::string target_project = "proj-beta";

    cyber::umem::SolvedUnit verified;
    verified.project  = source_project;
    verified.problem  = "bounded ring buffer wrap";
    verified.approach = "modulo index with mask";
    verified.result   = "wraps without overflow";
    verified.tags     = {"ring"};
    const std::string verified_id = memory.remember(verified, err);
    CHECK(!verified_id.empty());
    CHECK(memory.promote(verified_id, "receipt:sha256:" + std::string(64, 'a'), err));

    cyber::umem::SolvedUnit candidate;
    candidate.project  = source_project;
    candidate.problem  = "speculative prefetch depth";
    candidate.approach = "two-step lookahead";
    const std::string candidate_id = memory.remember(candidate, err);
    CHECK(!candidate_id.empty());

    cyber::umem::SolvedUnit quarantined;
    quarantined.project  = source_project;
    quarantined.problem  = "vendored left-pad shim";
    quarantined.approach = "copy the upstream file";
    const std::string quarantined_id = memory.remember(quarantined, err);
    CHECK(!quarantined_id.empty());
    CHECK(memory.quarantine(quarantined_id, "third-party rights unknown", err));

    CHECK_EQ(memory.count(cyber::umem::UnitState::Verified), std::size_t{1});
    CHECK_EQ(memory.count(cyber::umem::UnitState::Candidate), std::size_t{1});
    CHECK_EQ(memory.count(cyber::umem::UnitState::Quarantined), std::size_t{1});
    /* A quarantined unit is never recalled, so it can never be a transfer source. */
    CHECK(memory.recall("vendored left-pad shim", 8).empty());

    const std::string source_root =
        (fs::path(home_path()) / "Documents" / "Github" / "cpt-repo").string();
    TransferLedger provenance((root / "provenance.sqlite").string());
    TransferLedger target_ledger((root / "target.sqlite").string());

    const TransferStats first = transfer_verified_units(
        memory, bus, provenance, source_project, target_project, source_root);
    CHECK_EQ(first.verified_units, std::size_t{1});
    CHECK_EQ(first.transferred, std::size_t{1});
    CHECK_EQ(first.skipped_not_verified, std::size_t{1});
    CHECK_EQ(first.received_verified, std::size_t{1});
    CHECK(first.absorbed);

    /* Provenance: exactly one row in the exporter's ledger (the provenance
     * record itself), zero in the target project's ledger, one bus finding. */
    CHECK_EQ(provenance.all().size(), std::size_t{1});
    CHECK(target_ledger.all().empty());
    CHECK_EQ(bus.count(), std::size_t{1});

    const auto verified_unit = find_unit(memory, verified_id);
    CHECK(verified_unit.has_value());
    if (!verified_unit.has_value()) return;

    const TransferRow row = provenance.all().front();
    CHECK_EQ(row.source_sha256, verified_unit->sha256);
    CHECK(row.source_path.find(verified_id) != std::string::npos);
    CHECK(row.target_path.rfind(target_project + "/", 0) == 0);
    CHECK(row.concept_summary.find(source_project) != std::string::npos);
    CHECK(row.concept_summary.find(target_project) != std::string::npos);
    const std::string canon = provenance.to_canonical_json();
    CHECK(canon.find(verified_unit->sha256) != std::string::npos);
    CHECK(canon.find(source_project) != std::string::npos);
    CHECK(canon.find(target_project) != std::string::npos);
    CHECK(cyber::kg::audit(provenance).violations.empty());

    const auto findings = bus.subscribe(target_project, 0,
                                        std::numeric_limits<std::size_t>::max());
    CHECK_EQ(findings.size(), std::size_t{1});
    if (!findings.empty()) {
        CHECK(findings[0].project == target_project);
        CHECK(findings[0].evidence.find("source_project=" + source_project) != std::string::npos);
        CHECK(findings[0].evidence.find("target_project=" + target_project) != std::string::npos);
        CHECK(findings[0].evidence.find(verified_unit->sha256) != std::string::npos);
        CHECK(findings[0].text.find(verified_unit->problem) != std::string::npos);
        CHECK(findings[0].evidence.find(quarantined_id) == std::string::npos);
        CHECK(findings[0].evidence.find(candidate_id) == std::string::npos);
    }

    /* The target receives exactly the verified unit, and nothing else. */
    const auto target_units = project_units(memory, target_project);
    CHECK_EQ(target_units.size(), std::size_t{1});
    if (!target_units.empty()) {
        CHECK(target_units[0].state == cyber::umem::UnitState::Verified);
        CHECK(target_units[0].problem.find(verified_unit->problem) != std::string::npos);
        CHECK(target_units[0].evidence.find(verified_unit->sha256) != std::string::npos);
        CHECK(target_units[0].evidence.find(source_project) != std::string::npos);
        CHECK(target_units[0].evidence.rfind("transferred:", 0) == 0);
        CHECK(target_units[0].id != quarantined_id);
        CHECK(target_units[0].id != candidate_id);
    }
    const auto per_project = memory.per_project();
    CHECK(per_project.count(source_project) == 1);
    CHECK(per_project.count(target_project) == 1);
    if (per_project.count(source_project) == 1 && per_project.count(target_project) == 1) {
        CHECK_EQ(per_project.at(source_project), std::size_t{3});
        CHECK_EQ(per_project.at(target_project), std::size_t{1});
    }

    /* Rights default-deny on export: the quarantined unit is redacted. */
    const fs::path export_path = root / "alpha_export.md";
    CHECK(memory.export_markdown(source_project, export_path.string(), err));
    const std::string md = read_all(export_path);
    CHECK(md.find(verified_unit->problem) != std::string::npos);
    CHECK(md.find(quarantined.problem) == std::string::npos);
    CHECK(md.find("quarantined rows are redacted") != std::string::npos);

    /* Idempotent: a second pass transfers nothing and writes no new rows. */
    const TransferStats second = transfer_verified_units(
        memory, bus, provenance, source_project, target_project, source_root);
    CHECK_EQ(second.transferred, std::size_t{0});
    CHECK_EQ(second.received_verified, std::size_t{0});
    CHECK_EQ(provenance.all().size(), std::size_t{1});
    CHECK_EQ(bus.count(), std::size_t{1});
    CHECK_EQ(project_units(memory, target_project).size(), std::size_t{1});
    CHECK_EQ(memory.count(cyber::umem::UnitState::Quarantined), std::size_t{1});
}

void prepare_environment() {
    std::error_code ec;
    fs::remove_all(kE2E, ec);
    fs::create_directories(kE2E / "home", ec);
    CHECK(::setenv("HOME", (kE2E / "home").c_str(), 1) == 0);
    fs::create_directories(local_repo_path(), ec);
    fs::create_directories(kArbitraryRepo, ec);
}

} // namespace

int main(int argc, char** argv) {
    std::string requested_case;
    std::string requested_fixture;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) requested_case = argv[++i];
        if (arg == "--fixture" && i + 1 < argc) requested_fixture = argv[++i];
    }

    prepare_environment();

    RepoFixture fixture;
    const std::string fx_path = fixture_path(requested_fixture);
    const bool fixture_ok = load_repo_fixture(fx_path, &fixture);

    std::vector<std::pair<std::string, int>> per_case;
    const auto run_case = [&per_case](const char* name, auto&& fn) {
        const int before = checks;
        fn();
        per_case.emplace_back(name, checks - before);
    };

    if (!requested_case.empty()) {
        if (requested_case != "operator_owned_and_repo_uid") {
            std::fprintf(stderr, "test_transfer_ledger: unknown --case %s\n",
                         requested_case.c_str());
            return 2;
        }
        if (!fixture_ok) {
            std::fprintf(stderr,
                         "RED:rights:local-owner-quarantined-or-thirdparty-leaked: "
                         "fixture unreadable: %s\n",
                         fx_path.c_str());
            return 1;
        }
        run_case("operator_owned", [&] { test_operator_owned(fixture); });
        run_case("repo_uid_resolution", [&] { test_repo_uid_resolution(fixture); });
        run_case("repo_uid_fixture_registry", [&] { test_repo_uid_fixture_registry(fixture); });
        if (failures == 0) {
            std::printf("PASS:operator_owned_and_repo_uid\n");
            return 0;
        }
        std::printf("RED:rights:local-owner-quarantined-or-thirdparty-leaked: "
                    "%d failure(s) in %d assertions\n",
                    failures, checks);
        return 1;
    }

    CHECK(fixture_ok);
    run_case("operator_owned", [&] { test_operator_owned(fixture); });
    run_case("repo_uid_resolution", [&] { test_repo_uid_resolution(fixture); });
    run_case("repo_uid_fixture_registry", [&] { test_repo_uid_fixture_registry(fixture); });
    run_case("license_classification", test_license_classification);
    run_case("longest_run", test_longest_run);
    run_case("add_gates_and_roundtrip", test_add_gates_and_roundtrip);
    run_case("canonical_and_receipt", test_canonical_and_receipt);
    run_case("audit", test_audit);
    run_case("vendored_as_owned", test_vendored_as_owned);
    run_case("w10_p3_verified_transfer", test_w10_p3_verified_transfer);

    if (failures == 0) {
        std::printf("test_transfer_ledger: PASS (%d assertions)\n", checks);
        for (const auto& [name, count] : per_case) {
            std::printf("  case %-28s %4d assertions\n", name.c_str(), count);
        }
        return 0;
    }
    std::printf("test_transfer_ledger: %d FAILURE(S) in %d assertions\n", failures, checks);
    return 1;
}
