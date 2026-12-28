/*
 * CYBER_DOMAIN_PACK_ABI_V2 / 12 canonical packs - differential harness.
 *
 * Every group is driven through the public headers
 * (include/cyber/domain_pack_abi.hpp and domain_pack_abi_v2.hpp) and the real
 * catalog (config/domain_packs/catalog.v2.json).  Each negative case carries a
 * positive control, so a check cannot pass because the signal is always on.
 *
 * Cutwire cases (Plan 31 Appendix N):
 *   --case block_gpl_into_closed    (CW_31_39)
 *   --case enforce_offline_fixture  (CW_31_40)
 *   --case ro_toolchain_allowlist   (CW_31_41)
 *   --case catch_pem_and_verso_key  (CW_31_42)
 * plus V1 backward detection, discovery exclusions, NO_HOST_INSMOD,
 * parent-directory hygiene and 1-bit struct_size tamper.
 *
 * Scratch lives under the per-process ScratchRoot ($TMPDIR, else /tmp/opencode).
 */

#include "cyber/domain_pack_abi.hpp"
#include "cyber/domain_pack_abi_v2.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/sandbox.hpp"

#include "harness_root.hpp"

#include "scratch_root.hpp"

#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

using cyber::domain::v2::CatalogV2;
using cyber::domain::v2::DiscoveryResult;
using cyber::domain::v2::DomainPackV2;
using cyber::domain::v2::LoadCatalogResult;
using cyber::domain::v2::PackAbiRevision;
using cyber::domain::v2::PackStageV2;
using cyber::domain::v2::ReadResult;
using cyber::domain::v2::SecretPreflightResult;
using cyber::domain::v2::StageRunReport;
using cyber::domain::v2::TransferAuthorization;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& name, const std::string& detail = {}) {
    if (condition) {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << name;
        if (!detail.empty()) std::cerr << " (" << detail << ")";
        std::cerr << "\n";
    }
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

void write_file(const fs::path& path, const std::string& text) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

struct Scratch {
    fs::path path;
    explicit Scratch(const std::string& tag) {
        static test_support::ScratchRoot root;
        static int counter = 0;
        std::error_code ec;
        path = root.path() / ("p31l141_" + tag + "_" + std::to_string(++counter));
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
    }
    ~Scratch() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    Scratch(const Scratch&) = delete;
    Scratch& operator=(const Scratch&) = delete;
};

fs::path catalog_path() {
    return fs::path(test_support::harness_root()) / "config" / "domain_packs" /
           "catalog.v2.json";
}

bool load_catalog(CatalogV2* out, std::string* err) {
    LoadCatalogResult result = cyber::domain::v2::load_catalog_v2(catalog_path());
    if (!result.ok) {
        *err = result.error;
        return false;
    }
    *out = std::move(result.catalog);
    return true;
}

const DomainPackV2* find_pack(const CatalogV2& catalog, std::string_view prefix) {
    for (const DomainPackV2& pack : catalog.packs) {
        if (pack.pack_id.rfind(prefix, 0) == 0) return &pack;
    }
    return nullptr;
}

/* Injected transport: counts how many stages the loader authorized. */
struct MockTransport {
    int                      calls = 0;
    std::vector<std::string> stages;
};

int mock_transport(void* context, const PackStageV2& stage) {
    auto* mock = static_cast<MockTransport*>(context);
    ++mock->calls;
    mock->stages.push_back(stage.name);
    return 0;
}

bool has_file(const DiscoveryResult& result, const std::string& path) {
    return std::find(result.files.begin(), result.files.end(), path) != result.files.end();
}

/* ------------------------------------------------------------------ */
/* All 12 canonical packs parse, validate and cover the mandatory globs. */
/* ------------------------------------------------------------------ */
void case_parse_all_12() {
    CatalogV2 catalog;
    std::string err;
    check(load_catalog(&catalog, &err), "catalog.v2.json loads", err);
    check(catalog.schema_version == "2.0", "schema_version is 2.0", catalog.schema_version);
    check(catalog.abi_version == CYBER_DOMAIN_PACK_ABI_V2, "catalog abi_version is 2");
    check(catalog.packs.size() == 12, "exactly 12 canonical packs",
          std::to_string(catalog.packs.size()));

    for (int i = 1; i <= 12; ++i) {
        char prefix[16];
        std::snprintf(prefix, sizeof(prefix), "P%02d", i);
        const DomainPackV2* pack = find_pack(catalog, prefix);
        check(pack != nullptr, std::string("pack present: ") + prefix);
        if (pack == nullptr) continue;

        std::string manifest_err;
        check(cyber::domain::v2::validate_manifest_v2(pack->manifest(), &manifest_err),
              std::string("manifest validates: ") + pack->pack_id, manifest_err);
        check(!pack->stages.empty(), std::string("stages non-empty: ") + pack->pack_id);
        check(pack->max_rss_bytes > 0 && pack->max_worktrees > 0,
              std::string("resource bounds set: ") + pack->pack_id);
        check(pack->rights_policy <= CYBER_RIGHTS_COPYLEFT_GPL,
              std::string("rights policy known: ") + pack->pack_id);
        check(cyber::domain::v2::excluded_globs_cover(pack->excluded_globs_csv, "vendor") &&
                  cyber::domain::v2::excluded_globs_cover(pack->excluded_globs_csv, "venv") &&
                  cyber::domain::v2::excluded_globs_cover(pack->excluded_globs_csv,
                                                         "node_modules") &&
                  cyber::domain::v2::excluded_globs_cover(pack->excluded_globs_csv,
                                                         ".opencode/state/cwm"),
              std::string("mandatory globs covered: ") + pack->pack_id);
    }

    /* Non-vacuity: the same validator rejects a mutated manifest and broken JSON. */
    const DomainPackV2* p01 = find_pack(catalog, "P01");
    if (p01 != nullptr) {
        DomainPackV2 bad = *p01;
        bad.excluded_globs_csv = "build/**";
        std::string bad_err;
        check(!cyber::domain::v2::validate_manifest_v2(bad.manifest(), &bad_err),
              "mandatory-glob removal rejected");
        check(contains(bad_err, "EXCLUDED_GLOB_MISSING"), "typed glob error", bad_err);

        DomainPackV2 unknown = *p01;
        unknown.rights_policy = static_cast<CyberPackRightsPolicyV2>(99);
        check(!cyber::domain::v2::validate_manifest_v2(unknown.manifest(), &bad_err),
              "unknown rights policy rejected");
        check(contains(bad_err, "UNKNOWN_RIGHTS_POLICY"), "typed rights error", bad_err);
    }
    CatalogV2 broken;
    std::string json_err;
    check(!cyber::domain::v2::parse_catalog_json("{", &broken, &json_err),
          "truncated catalog JSON rejected");
    check(contains(json_err, "DOMAIN_PACK_V2_JSON"), "typed JSON error", json_err);
}

/* ------------------------------------------------------------------ */
/* (a) ABI dispatch: V1 still loads through V1, V2 never reinterprets. */
/* ------------------------------------------------------------------ */
void case_abi_backward_detection() {
    using cyber::domain::v2::detect_pack_abi;
    using cyber::domain::v2::pack_abi_revision_name;

    check(detect_pack_abi(CYBER_DOMAIN_PACK_ABI_V1) == PackAbiRevision::V1,
          "abi_version 1 detects V1");
    check(detect_pack_abi(CYBER_DOMAIN_PACK_ABI_V2) == PackAbiRevision::V2,
          "abi_version 2 detects V2");
    check(detect_pack_abi(0) == PackAbiRevision::Unknown, "abi_version 0 is Unknown");
    check(detect_pack_abi(3) == PackAbiRevision::Unknown, "abi_version 3 is Unknown");
    check(std::string(pack_abi_revision_name(PackAbiRevision::V1)) == "V1", "V1 is named");
    check(std::string(pack_abi_revision_name(PackAbiRevision::V2)) == "V2", "V2 is named");
    check(std::string(pack_abi_revision_name(PackAbiRevision::Unknown)) == "UNKNOWN",
          "Unknown is named");

    /* The V1 manifest is a real 72-byte struct too: struct_size alone cannot
     * tell the revisions apart, so abi_version is the only safe discriminator. */
    check(sizeof(CyberPackManifestV1) == sizeof(CyberPackManifestV2),
          "V1 and V2 have the same struct_size on this target (abi_version is the key)",
          std::to_string(sizeof(CyberPackManifestV1)) + " vs " +
              std::to_string(sizeof(CyberPackManifestV2)));

    CyberPackManifestV1 v1{};
    v1.abi_version = CYBER_DOMAIN_PACK_ABI_V1;
    v1.struct_size = static_cast<uint32_t>(sizeof(CyberPackManifestV1));
    v1.pack_id = "generic.cpp23.cmake";
    v1.language_set = "cpp";
    v1.build_cmd = "g++ -std=c++23 -c pack.cpp";
    v1.test_cmd = "ctest --output-on-failure";
    v1.bench_cmd = nullptr;
    v1.rights_policy = "OPERATOR_OWNED";
    v1.max_rss_bytes = 0;
    v1.max_worktrees = 1;
    v1.reserved_flags = 0;

    std::string err;
    check(cyber::domain::validate_domain_pack_manifest(v1, {}, &err),
          "a V1 pack still loads through the V1 path", err);

    /* The same bytes, declared as V2, are refused before any field is read. */
    CyberPackManifestV2 as_v2{};
    as_v2.abi_version = v1.abi_version;
    as_v2.struct_size = static_cast<uint32_t>(sizeof(CyberPackManifestV2));
    check(!cyber::domain::v2::validate_manifest_v2(as_v2, &err),
          "a V1 revision is refused by the V2 validator");
    check(err == "ABI_VERSION_OR_SIZE_MISMATCH", "typed ABI refusal", err);

    /* A V1 manifest with a wrong size is still refused on the V1 path. */
    v1.struct_size = static_cast<uint32_t>(sizeof(CyberPackManifestV1) - 1);
    check(!cyber::domain::validate_domain_pack_manifest(v1, {}, &err),
          "a 1-byte V1 struct_size tamper is refused");
    check(err == "ABI_VERSION_OR_SIZE_MISMATCH", "typed V1 size refusal", err);
}

/* ------------------------------------------------------------------ */
/* CW_31_39: CopyleftGpl source can never egress to a non-GPL target.  */
/* ------------------------------------------------------------------ */
void case_block_gpl_into_closed() {
    using cyber::domain::v2::authorize_transfer;
    using cyber::domain::v2::copy_refusal_reason;
    using cyber::domain::v2::may_copy_source;

    check(!may_copy_source(CYBER_RIGHTS_COPYLEFT_GPL, CYBER_RIGHTS_OPERATOR_OWNED),
          "GPL -> OPERATOR_OWNED denied");
    check(!may_copy_source(CYBER_RIGHTS_COPYLEFT_GPL, CYBER_RIGHTS_PERMISSIVE_OSS),
          "GPL -> PERMISSIVE_OSS denied");
    check(!may_copy_source(CYBER_RIGHTS_COPYLEFT_GPL, CYBER_RIGHTS_QUARANTINE),
          "GPL -> QUARANTINE denied");
    check(may_copy_source(CYBER_RIGHTS_COPYLEFT_GPL, CYBER_RIGHTS_COPYLEFT_GPL),
          "GPL -> GPL allowed (control)");
    check(may_copy_source(CYBER_RIGHTS_PERMISSIVE_OSS, CYBER_RIGHTS_OPERATOR_OWNED),
          "permissive -> operator allowed (control)");
    check(!may_copy_source(CYBER_RIGHTS_QUARANTINE, CYBER_RIGHTS_OPERATOR_OWNED),
          "quarantine never egresses");

    const std::string reason =
        copy_refusal_reason(CYBER_RIGHTS_COPYLEFT_GPL, CYBER_RIGHTS_OPERATOR_OWNED);
    check(contains(reason, "COPYLEFT_GPL_EGRESS"), "typed GPL refusal", reason);
    check(copy_refusal_reason(CYBER_RIGHTS_COPYLEFT_GPL, CYBER_RIGHTS_COPYLEFT_GPL).empty(),
          "no refusal when target is GPL");

    /* Real catalog packs: P10 is the GPL kernel pack, P01 is operator-owned. */
    CatalogV2 catalog;
    std::string err;
    if (!load_catalog(&catalog, &err)) {
        check(false, "catalog loads", err);
        return;
    }
    const DomainPackV2* p10 = find_pack(catalog, "P10");
    const DomainPackV2* p01 = find_pack(catalog, "P01");
    check(p10 != nullptr && p10->rights_policy == CYBER_RIGHTS_COPYLEFT_GPL,
          "P10 is COPYLEFT_GPL");
    check(p01 != nullptr && p01->rights_policy == CYBER_RIGHTS_OPERATOR_OWNED,
          "P01 is OPERATOR_OWNED");
    if (p10 == nullptr || p01 == nullptr) return;

    check(!may_copy_source(p10->rights_policy, p01->rights_policy),
          "catalog P10 GPL cannot egress into P01");
    check(may_copy_source(p10->rights_policy, p10->rights_policy),
          "catalog P10 GPL may stay in P10");

    /* The transfer gate: a refusal authorizes zero stages. */
    const TransferAuthorization denied = authorize_transfer(*p10, *p01);
    check(!denied.allowed, "GPL -> operator transfer refused");
    check(denied.reason == "RED:copyleft-gpl-egress", "cutwire reason is RED:copyleft-gpl-egress",
          denied.reason);
    check(denied.stages.empty(), "a refused transfer exposes no stage");
    int work = 0;
    for (const std::string& stage : denied.stages) {
        (void)stage;
        ++work;
    }
    check(work == 0, "zero work done on a rights violation", std::to_string(work));

    const TransferAuthorization allowed = authorize_transfer(*p10, *p10);
    check(allowed.allowed && !allowed.stages.empty(), "GPL -> GPL transfer allowed");
    check(allowed.reason.empty(), "an allowed transfer has no RED reason");
    check(allowed.stages.size() == p10->stages.size(),
          "an allowed transfer lists the target stages",
          std::to_string(allowed.stages.size()) + " vs " +
              std::to_string(p10->stages.size()));

    DomainPackV2 quarantine = *p01;
    quarantine.rights_policy = CYBER_RIGHTS_QUARANTINE;
    const TransferAuthorization held = authorize_transfer(quarantine, *p01);
    check(!held.allowed && held.reason == "RED:quarantine-egress" && held.stages.empty(),
          "quarantine source never egresses", held.reason);
}

/* ------------------------------------------------------------------ */
/* CW_31_40: REQUIRE_OFFLINE_FIXTURE is enforced, not decorative.      */
/* ------------------------------------------------------------------ */
void case_enforce_offline_fixture() {
    CatalogV2 catalog;
    std::string err;
    if (!load_catalog(&catalog, &err)) {
        check(false, "catalog loads", err);
        return;
    }
    const DomainPackV2* p07 = find_pack(catalog, "P07");
    const DomainPackV2* p08 = find_pack(catalog, "P08");
    const DomainPackV2* p01 = find_pack(catalog, "P01");
    check(p07 != nullptr && (p07->isolation_flags & CYBER_ISO_REQUIRE_OFFLINE_FIXTURE) != 0,
          "P07 declares REQUIRE_OFFLINE_FIXTURE");
    if (p07 == nullptr || p01 == nullptr) return;

    Scratch scratch("offline");
    const fs::path wt = scratch.path / "wt";
    fs::create_directories(wt);

    MockTransport mock;
    std::string iso_err;
    check(!cyber::domain::v2::check_isolation(*p07, wt, &iso_err),
          "missing offline fixture refused");
    check(contains(iso_err, "OFFLINE_FIXTURE_MISSING"), "typed fixture error", iso_err);

    StageRunReport run = cyber::domain::v2::run_stages(*p07, wt, &mock_transport, &mock);
    check(!run.ok && mock.calls == 0,
          "missing fixture runs zero transport calls", std::to_string(mock.calls));

    fs::create_directories(wt / "tests" / "fixtures");
    iso_err.clear();
    check(cyber::domain::v2::check_isolation(*p07, wt, &iso_err),
          "offline fixture present accepted", iso_err);

    /* Positive control: an offline pack runs exactly its declared stages. */
    mock = MockTransport{};
    run = cyber::domain::v2::run_stages(*p07, wt, &mock_transport, &mock);
    check(run.ok && mock.calls == static_cast<int>(p07->stages.size()),
          "offline stages run through the mock transport",
          std::to_string(mock.calls) + " calls, " + run.error);

    /* A network-shaped stage is refused by the offline-fixture promise. */
    DomainPackV2 live = *p07;
    live.stages.push_back(
        PackStageV2{"live_probe", {"curl", "https://example.invalid"}, {}, {}, false});
    mock = MockTransport{};
    iso_err.clear();
    check(!cyber::domain::v2::check_isolation(live, wt, &iso_err),
          "live URL refused under REQUIRE_OFFLINE_FIXTURE");
    check(contains(iso_err, "OFFLINE_FIXTURE_VIOLATION"), "typed offline error", iso_err);
    run = cyber::domain::v2::run_stages(live, wt, &mock_transport, &mock);
    check(!run.ok && mock.calls == 0,
          "offline-fixture violation: mock transport counts 0 calls",
          std::to_string(mock.calls));

    /* The same URL under DENY_LIVE_NET_ACTUATION alone is also refused. */
    if (p08 != nullptr) {
        DomainPackV2 net = *p08;
        net.stages.push_back(
            PackStageV2{"live_probe", {"curl", "https://example.invalid"}, {}, {}, false});
        mock = MockTransport{};
        iso_err.clear();
        check(!cyber::domain::v2::check_isolation(net, wt, &iso_err),
              "live URL refused under DENY_LIVE_NET_ACTUATION");
        check(contains(iso_err, "LIVE_NET_ACTUATION"), "typed live-net error", iso_err);
        run = cyber::domain::v2::run_stages(net, wt, &mock_transport, &mock);
        check(!run.ok && mock.calls == 0, "live-net violation: 0 transport calls");
    }

    /* A pack without the flag needs no fixture (control). */
    std::string control_err;
    check(cyber::domain::v2::check_isolation(*p01, wt, &control_err),
          "pack without the flag needs no fixture (control)", control_err);
}

/* ------------------------------------------------------------------ */
/* (c) NO_HOST_INSMOD is enforced before any stage runs.               */
/* ------------------------------------------------------------------ */
void case_no_host_insmod() {
    CatalogV2 catalog;
    std::string err;
    if (!load_catalog(&catalog, &err)) {
        check(false, "catalog loads", err);
        return;
    }
    const DomainPackV2* p10 = find_pack(catalog, "P10");
    check(p10 != nullptr && (p10->isolation_flags & CYBER_ISO_NO_HOST_INSMOD) != 0,
          "P10 declares NO_HOST_INSMOD");
    if (p10 == nullptr) return;

    Scratch scratch("insmod");
    const fs::path wt = scratch.path / "wt";
    fs::create_directories(wt);

    MockTransport mock;
    std::string iso_err;
    for (const char* verb : {"insmod", "modprobe", "rmmod"}) {
        DomainPackV2 bad = *p10;
        bad.stages.push_back(PackStageV2{"kmod", {verb, "evil.ko"}, {}, {}, false});
        iso_err.clear();
        check(!cyber::domain::v2::check_isolation(bad, wt, &iso_err),
              std::string("host module load refused: ") + verb);
        check(contains(iso_err, "FORBIDDEN_STAGE_ARGV"), "typed insmod error", iso_err);
        mock = MockTransport{};
        const StageRunReport run =
            cyber::domain::v2::run_stages(bad, wt, &mock_transport, &mock);
        check(!run.ok && mock.calls == 0,
              std::string("zero transport calls for ") + verb,
              std::to_string(mock.calls));
    }

    /* Positive control: the unmodified pack runs. */
    mock = MockTransport{};
    const StageRunReport run = cyber::domain::v2::run_stages(*p10, wt, &mock_transport, &mock);
    check(run.ok && mock.calls == static_cast<int>(p10->stages.size()),
          "unmodified P10 runs (control)", run.error);
}

/* ------------------------------------------------------------------ */
/* CW_31_41: allowed_toolchain_roots is a read-only confinement list. */
/* ------------------------------------------------------------------ */
void case_ro_toolchain_allowlist() {
    CatalogV2 catalog;
    std::string err;
    if (!load_catalog(&catalog, &err)) {
        check(false, "catalog loads", err);
        return;
    }
    const DomainPackV2* p09 = find_pack(catalog, "P09");
    check(p09 != nullptr && !p09->allowed_toolchain_roots_csv.empty(),
          "P09 declares a read-only toolchain root");
    if (p09 == nullptr) return;

    Scratch scratch("toolchain");
    const fs::path wt = scratch.path / "wt";
    const fs::path ext = scratch.path / "ext" / "lib" / "modules";
    const fs::path outside = scratch.path / "outside";
    fs::create_directories(wt / "build");
    fs::create_directories(ext / "6.1.0");
    fs::create_directories(outside);
    write_file(wt / "src" / "main.cpp", "int main() { return 0; }\n");
    write_file(ext / "6.1.0" / "modules.dep", "kernel/drivers/fixture.ko:\n");
    write_file(outside / "secret.txt", "not yours\n");

    DomainPackV2 pack = *p09;
    pack.allowed_toolchain_roots_csv = ext.string();

    std::string iso_err;
    DomainPackV2 good = pack;
    good.stages.push_back(PackStageV2{"ubt", {(ext / "6.1.0" / "modules.dep").string()},
                                      {}, {}, false});
    check(cyber::domain::v2::check_isolation(good, wt, &iso_err),
          "declared toolchain root allowed", iso_err);

    /* A real read of the allowed external root succeeds. */
    const ReadResult ext_read =
        cyber::domain::v2::read_within_toolchain_roots(pack, wt, ext / "6.1.0" / "modules.dep");
    check(ext_read.ok && contains(ext_read.content, "fixture.ko"),
          "read of an allowed external root succeeds", ext_read.error);

    /* A read outside worktree and roots is denied before any byte is read. */
    const ReadResult outside_read =
        cyber::domain::v2::read_within_toolchain_roots(pack, wt, outside / "secret.txt");
    check(!outside_read.ok && outside_read.content.empty(),
          "read outside the allowed roots denied", outside_read.error);
    check(contains(outside_read.error, "TOOLCHAIN_ROOT_DENIED"), "typed read denial",
          outside_read.error);

    /* The worktree itself stays readable. */
    const ReadResult wt_read =
        cyber::domain::v2::read_within_toolchain_roots(pack, wt, wt / "src" / "main.cpp");
    check(wt_read.ok && contains(wt_read.content, "int main"), "worktree read allowed",
          wt_read.error);

    /* A symlink inside the allowed root may not widen the read. */
    std::error_code ec;
    fs::create_directory_symlink(outside, ext / "escape", ec);
    check(!ec, "escape symlink created", ec.message());
    const ReadResult link_read =
        cyber::domain::v2::read_within_toolchain_roots(pack, wt, ext / "escape" / "secret.txt");
    check(!link_read.ok && contains(link_read.error, "TOOLCHAIN_ROOT_DENIED"),
          "symlink escape denied", link_read.error);

    /* A `..` component is refused outright. */
    const ReadResult dotdot =
        cyber::domain::v2::read_within_toolchain_roots(pack, wt, wt / ".." / "ext");
    check(!dotdot.ok && contains(dotdot.error, "DOTDOT"), "dotdot read refused", dotdot.error);

    /* An undeclared root in argv is refused by check_isolation. */
    DomainPackV2 escape = pack;
    escape.stages.push_back(PackStageV2{"cc", {"/opt/evil/toolchain/bin/cc"}, {}, {}, false});
    check(!cyber::domain::v2::check_isolation(escape, wt, &iso_err),
          "undeclared toolchain root refused");
    check(contains(iso_err, "TOOLCHAIN_ROOT_DENIED"), "typed toolchain error", iso_err);

    /* A relative root is never accepted. */
    DomainPackV2 relative = pack;
    relative.allowed_toolchain_roots_csv = "opt/relative";
    check(!cyber::domain::v2::check_isolation(relative, wt, &iso_err),
          "relative toolchain root refused");
    check(contains(iso_err, "TOOLCHAIN_ROOT_INVALID"), "typed root error", iso_err);

    /* The root is read-only: a write target below it is refused. */
    std::string guard_err;
    check(!cyber::domain::v2::guard_write_path(pack, wt, ext / "6.1.0" / "new.o", &guard_err),
          "write into a toolchain root refused");
    check(contains(guard_err, "TOOLCHAIN_ROOT_READ_ONLY"), "typed read-only error", guard_err);
}

/* ------------------------------------------------------------------ */
/* (e) The same read policy under the real Landlock jail.              */
/* ------------------------------------------------------------------ */
void case_landlock_read_confinement() {
    Scratch scratch("landlock");
    const fs::path wt = scratch.path / "wt";
    const fs::path ext = scratch.path / "ext" / "lib" / "modules";
    const fs::path outside = scratch.path / "outside";
    fs::create_directories(wt);
    fs::create_directories(ext);
    fs::create_directories(outside);
    write_file(wt / "ok.txt", "worktree\n");
    write_file(ext / "modules.dep", "kernel/fixture.ko:\n");
    write_file(outside / "secret.txt", "outside\n");

    const auto readable = [](const fs::path& path) {
        std::ifstream in(path, std::ios::binary);
        return in.good();
    };
    check(readable(ext / "modules.dep") && readable(outside / "secret.txt"),
          "control: both files are readable without a jail");

    cyber::sandbox::LandlockPolicy policy;
    policy.read_only_paths = {wt.string(), ext.string()};
    policy.block_network = true;
    policy.allow_ro_fallback_on_enosys = false;

    const cyber::sandbox::SandboxExecResult result =
        cyber::sandbox::run_in_landlock_jail(policy, [&]() -> int {
            std::ifstream inside(ext / "modules.dep", std::ios::binary);
            if (!inside.good()) return 10; /* allowed root unreadable */
            std::ifstream leaked(outside / "secret.txt", std::ios::binary);
            if (leaked.good()) return 11; /* jail did not confine */
            return 0;
        });

    if (!result.ok || result.used_ro_fallback) {
        /* Honest absence: no real Landlock in this run, never a pass. */
        std::cout << "[NODATA] Landlock runtime enforcement unavailable ("
                  << (result.error.empty() ? "ro-fallback" : result.error) << ")\n";
        return;
    }
    check(result.exit_code == 0,
          "Landlock: allowed external root read succeeds, outside read denied",
          "exit=" + std::to_string(result.exit_code) +
              " abi=" + std::to_string(result.landlock_abi));
}

/* ------------------------------------------------------------------ */
/* CW_31_42: .env / .pem / verso operator key are pre-flight quarantined. */
/* ------------------------------------------------------------------ */
void case_catch_pem_and_verso_key() {
    CatalogV2 catalog;
    std::string err;
    if (!load_catalog(&catalog, &err)) {
        check(false, "catalog loads", err);
        return;
    }
    const DomainPackV2* p01 = find_pack(catalog, "P01");
    check(p01 != nullptr && (p01->isolation_flags & CYBER_ISO_ENFORCE_SECRET_PREFLIGHT) != 0,
          "P01 declares ENFORCE_SECRET_PREFLIGHT");
    if (p01 == nullptr) return;

    Scratch scratch("secrets");
    const fs::path wt = scratch.path / "wt";
    fs::create_directories(wt);

    const SecretPreflightResult clean = cyber::domain::v2::preflight_secrets(*p01, wt);
    check(clean.enforced && clean.clean && clean.quarantined.empty(),
          "clean worktree passes");

    write_file(wt / ".env", "SUBQ_API_KEY=not-a-real-key\n");
    write_file(wt / "certs" / "server.pem",
               "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n");
    write_file(wt / "verso.key", "operator-secret");
    write_file(wt / "notes.txt", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n");
    write_file(wt / "node_modules" / "dep" / "vendored.pem",
               "-----BEGIN PRIVATE KEY-----\n");
    write_file(wt / "build" / "generated.key", "ignored");

    const SecretPreflightResult found = cyber::domain::v2::preflight_secrets(*p01, wt);
    check(found.enforced && !found.clean, "secret-shaped tree quarantined");
    check(found.quarantined.size() == 4, "exactly the non-excluded secrets",
          std::to_string(found.quarantined.size()));
    const auto has = [&found](const std::string& path) {
        for (const auto& finding : found.quarantined) {
            if (finding.path == path) return true;
        }
        return false;
    };
    const auto reason_of = [&found](const std::string& path) {
        for (const auto& finding : found.quarantined) {
            if (finding.path == path) return finding.reason;
        }
        return std::string{};
    };
    check(has(".env"), "staged .env caught");
    check(contains(reason_of(".env"), "dotenv"), "typed .env reason", reason_of(".env"));
    check(has("certs/server.pem"), "pem key caught");
    check(has("verso.key"), "verso operator key caught");
    check(has("notes.txt"), "embedded private key caught");
    check(!has("node_modules/dep/vendored.pem"), "node_modules excluded");
    check(!has("build/generated.key"), "build excluded");

    DomainPackV2 unguarded = *p01;
    unguarded.isolation_flags = 0;
    const SecretPreflightResult skipped =
        cyber::domain::v2::preflight_secrets(unguarded, wt);
    check(!skipped.enforced && skipped.clean, "without the flag preflight is a no-op (control)");
}

/* ------------------------------------------------------------------ */
/* (d) excluded_globs prune discovery, not just a string comparison.   */
/* ------------------------------------------------------------------ */
void case_discovery_excludes() {
    CatalogV2 catalog;
    std::string err;
    if (!load_catalog(&catalog, &err)) {
        check(false, "catalog loads", err);
        return;
    }
    const DomainPackV2* p01 = find_pack(catalog, "P01");
    if (p01 == nullptr) {
        check(false, "P01 present");
        return;
    }

    Scratch scratch("discover");
    const fs::path wt = scratch.path / "wt";
    const fs::path outside = scratch.path / "outside";
    fs::create_directories(wt);
    fs::create_directories(outside);
    write_file(outside / "leaked.cpp", "// must never be discovered\n");

    const char* kExcluded[] = {
        "vendor/lib/x.cpp",
        "venv/lib/python3/site.py",
        "node_modules/pkg/index.js",
        ".opencode/state/cwm/ledger.json",
    };
    const char* kReal[] = {"src/a.cpp", "src/b.py", "README.md"};
    for (const char* rel : kExcluded) write_file(wt / rel, "excluded\n");
    for (const char* rel : kReal) write_file(wt / rel, "real\n");

    std::error_code ec;
    fs::create_directory_symlink(outside, wt / "linked", ec);
    check(!ec, "discovery symlink created", ec.message());

    const DiscoveryResult discovered = cyber::domain::v2::discover_sources(*p01, wt);
    check(discovered.ok, "discovery succeeds", discovered.error);
    check(discovered.files.size() == 3, "exactly the 3 real sources",
          std::to_string(discovered.files.size()));
    for (const char* rel : kReal) {
        check(has_file(discovered, rel), std::string("discovered: ") + rel);
    }
    for (const char* rel : kExcluded) {
        check(!has_file(discovered, rel), std::string("excluded: ") + rel);
        check(cyber::domain::v2::path_is_excluded(*p01, rel),
              std::string("glob matches: ") + rel);
    }
    check(!has_file(discovered, "linked/leaked.cpp"), "symlink target not followed");

    /* Non-vacuity: with no globs the same walk sees every file. */
    DomainPackV2 loose = *p01;
    loose.excluded_globs_csv.clear();
    const DiscoveryResult all = cyber::domain::v2::discover_sources(loose, wt);
    check(all.ok && all.files.size() == 7, "empty glob list discovers all 7 files",
          std::to_string(all.files.size()));
    for (const char* rel : kExcluded) {
        check(has_file(all, rel), std::string("without globs found: ") + rel);
    }

    const DiscoveryResult missing =
        cyber::domain::v2::discover_sources(*p01, scratch.path / "absent");
    check(!missing.ok && contains(missing.error, "ROOT_MISSING"),
          "missing root is a typed failure", missing.error);
}

/* ------------------------------------------------------------------ */
/* (f) Workspace-root hygiene: build/ data/ plans/ receipts/ stay inside. */
/* ------------------------------------------------------------------ */
void case_parent_dir_stray_write() {
    CatalogV2 catalog;
    std::string err;
    if (!load_catalog(&catalog, &err)) {
        check(false, "catalog loads", err);
        return;
    }
    const DomainPackV2* p01 = find_pack(catalog, "P01");
    check(p01 != nullptr && (p01->isolation_flags & CYBER_ISO_DENY_PARENT_DIR_WRITES) != 0,
          "P01 declares DENY_PARENT_DIR_WRITES");
    if (p01 == nullptr) return;

    Scratch scratch("parentdir");
    const fs::path wt = scratch.path / "wt";
    fs::create_directories(wt / "build");

    std::string guard_err;
    check(cyber::domain::v2::guard_write_path(*p01, wt, wt / "build" / "out.o", &guard_err),
          "write inside worktree allowed", guard_err);

    for (const char* dir : {"build", "data", "plans", "receipts"}) {
        const fs::path target = scratch.path / dir / "artifact";
        guard_err.clear();
        check(!cyber::domain::v2::guard_write_path(*p01, wt, target, &guard_err),
              std::string("outside worktree write blocked: ") + dir);
        check(contains(guard_err, "PARENT_DIR_WRITE"),
              std::string("typed parent-dir error: ") + dir, guard_err);
        check(cyber::domain::v2::guard_write_path(*p01, wt, wt / dir / "artifact", &guard_err),
              std::string("inside worktree write allowed: ") + dir, guard_err);
    }

    check(!cyber::domain::v2::guard_write_path(*p01, wt, wt / ".." / "escape" / "x",
                                               &guard_err),
          "dotdot write blocked");

    DomainPackV2 unguarded = *p01;
    unguarded.isolation_flags = 0;
    check(cyber::domain::v2::guard_write_path(unguarded, wt,
                                              scratch.path / "build" / "out.o",
                                              &guard_err),
          "control: guard off allows the sibling write");
}

/* ------------------------------------------------------------------ */
/* A one-bit struct_size tamper is a different ABI and is rejected.    */
/* ------------------------------------------------------------------ */
void case_struct_size_tamper() {
    CatalogV2 catalog;
    std::string err;
    if (!load_catalog(&catalog, &err)) {
        check(false, "catalog loads", err);
        return;
    }
    const DomainPackV2* p01 = find_pack(catalog, "P01");
    if (p01 == nullptr) {
        check(false, "P01 present");
        return;
    }

    CyberPackManifestV2 manifest = p01->manifest();
    std::string abi_err;
    check(cyber::domain::v2::validate_manifest_v2(manifest, &abi_err),
          "pristine manifest validates", abi_err);

    manifest.struct_size ^= 1u; /* exactly one bit */
    check(!cyber::domain::v2::validate_manifest_v2(manifest, &abi_err),
          "1-bit struct_size tamper rejected");
    check(abi_err == "ABI_VERSION_OR_SIZE_MISMATCH", "typed size error", abi_err);

    manifest = p01->manifest();
    manifest.abi_version = CYBER_DOMAIN_PACK_ABI_V2 - 1;
    check(!cyber::domain::v2::validate_manifest_v2(manifest, &abi_err) &&
              abi_err == "ABI_VERSION_OR_SIZE_MISMATCH",
          "abi version mismatch rejected", abi_err);

    manifest = p01->manifest();
    manifest.reserved_pad = 1;
    check(!cyber::domain::v2::validate_manifest_v2(manifest, &abi_err) &&
              contains(abi_err, "RESERVED_PAD"),
          "non-zero reserved pad rejected", abi_err);
}

/* ------------------------------------------------------------------ */
/* REQ-31-60: workspace repository coverage.  Every discovered repo    */
/* must be served by a pack; an unserved repo is reported, never       */
/* silently counted as covered.                                        */
/* ------------------------------------------------------------------ */
bool read_text(const fs::path& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out->assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return !in.bad();
}

fs::path inventory_path() {
    return fs::path(test_support::harness_root()) / "config" / "domain_packs" /
           "repo_inventory.v2.json";
}

bool load_inventory(std::vector<std::string>* repos, std::vector<std::string>* top_level,
                    std::string* workspace_root, std::string* err) {
    std::string text;
    if (!read_text(inventory_path(), &text)) {
        *err = "inventory unreadable";
        return false;
    }
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        *err = std::string("inventory JSON:") +
               cyber::json::parse_error_name(parsed.error);
        return false;
    }
    if (!cyber::json::read_string(parsed.value, "workspace_root", workspace_root)) {
        *err = "workspace_root missing";
        return false;
    }
    const cyber::json::Value* repo_items = parsed.value.find("repos");
    if (repo_items == nullptr || repo_items->kind != cyber::json::Value::Kind::Array) {
        *err = "repos[] missing";
        return false;
    }
    for (const cyber::json::Value& item : repo_items->items) {
        std::string root;
        if (!cyber::json::read_string(item, "root", &root)) {
            *err = "repos[].root missing";
            return false;
        }
        repos->push_back(root);
    }
    const cyber::json::Value* entries = parsed.value.find("top_level");
    if (entries == nullptr || entries->kind != cyber::json::Value::Kind::Array) {
        *err = "top_level[] missing";
        return false;
    }
    for (const cyber::json::Value& item : entries->items) {
        std::string name;
        if (!cyber::json::read_string(item, "name", &name)) {
            *err = "top_level[].name missing";
            return false;
        }
        top_level->push_back(name);
    }
    return true;
}

/* The workspace-index repository markers (src/adapter/workspace_index.cpp). */
bool looks_like_repo_root(const fs::path& dir) {
    std::error_code ec;
    if (fs::exists(dir / ".git", ec) || fs::exists(dir / ".cyber", ec)) return true;
    static constexpr const char* kManifests[] = {
        "CMakeLists.txt", "Cargo.toml", "package.json", "pyproject.toml", "go.mod",
        "Makefile", "meson.build", "BUILD", "BUILD.bazel", "pom.xml", "build.gradle",
        "settings.gradle", "tsconfig.json", "setup.py", "setup.cfg",
    };
    for (const char* name : kManifests) {
        if (fs::is_regular_file(dir / name, ec)) return true;
    }
    for (const fs::directory_entry& entry : fs::directory_iterator(dir, ec)) {
        if (entry.is_regular_file(ec)) {
            const std::string ext = entry.path().extension().string();
            if (ext == ".csproj" || ext == ".sln" || ext == ".fsproj" ||
                ext == ".vcxproj" || ext == ".cmake") {
                return true;
            }
        }
    }
    return false;
}

void case_repo_coverage() {
    CatalogV2 catalog;
    std::string err;
    if (!load_catalog(&catalog, &err)) {
        check(false, "catalog loads", err);
        return;
    }
    check(catalog.packs.size() == 12, "coverage: 12 canonical packs",
          std::to_string(catalog.packs.size()));
    for (const DomainPackV2& pack : catalog.packs) {
        check(!pack.repo_globs.empty(), "repo globs declared: " + pack.pack_id);
    }

    std::vector<std::string> repos;
    std::vector<std::string> top_level;
    std::string workspace_root;
    if (!load_inventory(&repos, &top_level, &workspace_root, &err)) {
        check(false, "repo inventory loads", err);
        return;
    }
    check(repos.size() == 66, "inventory documents 66 repo roots",
          std::to_string(repos.size()));
    check(std::set<std::string>(repos.begin(), repos.end()).size() == repos.size(),
          "inventory repo roots are unique");

    const cyber::domain::v2::RepoCoverage coverage =
        cyber::domain::v2::compute_repo_coverage(catalog, repos);
    check(coverage.repos_total == repos.size(), "coverage denominator is every repo",
          std::to_string(coverage.repos_total));
    check(coverage.uncovered.empty(), "no repo is unserved",
          coverage.uncovered.empty() ? std::string{} : coverage.uncovered.front());
    check(coverage.full(), "workspace repo coverage is 100%");
    check(coverage.repos_covered == coverage.repos_total, "all repos covered",
          std::to_string(coverage.repos_covered) + "/" +
              std::to_string(coverage.repos_total));
    check(coverage.multi_covered.empty(), "packs partition the workspace",
          std::to_string(coverage.multi_covered.size()));
    std::uint32_t per_pack_sum = 0;
    bool every_pack_serves = true;
    for (const cyber::domain::v2::RepoPackCount& entry : coverage.per_pack) {
        per_pack_sum += entry.repos;
        if (entry.repos == 0) every_pack_serves = false;
    }
    check(per_pack_sum == coverage.repos_total, "per-pack counts sum to the total",
          std::to_string(per_pack_sum));
    check(every_pack_serves, "every pack serves at least one repo");

    std::cout << "[ARTIFACT] repo_coverage " << coverage.to_json() << "\n";
    {
        /* CYBER_TEST_ARTIFACTS keeps the report for an audit; otherwise it is
         * still written (and validated) inside the disposable scratch dir. */
        const char* artifacts = std::getenv("CYBER_TEST_ARTIFACTS");
        if (artifacts != nullptr && artifacts[0] != '\0') {
            const fs::path dir(artifacts);
            fs::create_directories(dir);
            write_file(dir / "repo_coverage_report.json", coverage.to_json() + "\n");
            check(fs::is_regular_file(dir / "repo_coverage_report.json"),
                  "coverage report persisted to CYBER_TEST_ARTIFACTS");
        } else {
            Scratch scratch("coverage");
            write_file(scratch.path / "repo_coverage_report.json", coverage.to_json() + "\n");
            check(fs::is_regular_file(scratch.path / "repo_coverage_report.json"),
                  "coverage report artifact written");
        }
    }

    /* Non-vacuity: drop P05 from a scratch catalog and coverage must drop. */
    const DomainPackV2* p05 = find_pack(catalog, "P05");
    check(p05 != nullptr, "P05 present for the coverage drop test");
    if (p05 != nullptr) {
        CatalogV2 without = catalog;
        without.packs.erase(
            std::remove_if(without.packs.begin(), without.packs.end(),
                           [](const DomainPackV2& pack) {
                               return pack.pack_id.rfind("P05", 0) == 0;
                           }),
            without.packs.end());
        const cyber::domain::v2::RepoCoverage dropped =
            cyber::domain::v2::compute_repo_coverage(without, repos);
        std::uint32_t p05_served = 0;
        for (const cyber::domain::v2::RepoPackCount& entry : coverage.per_pack) {
            if (entry.pack_id.rfind("P05", 0) == 0) p05_served = entry.repos;
        }
        check(!dropped.full(), "removing P05 drops coverage below 100%");
        check(dropped.uncovered.size() == p05_served,
              "every P05 repo becomes uncovered",
              std::to_string(dropped.uncovered.size()) + " vs " +
                  std::to_string(p05_served));
        check(std::find(dropped.uncovered.begin(), dropped.uncovered.end(),
                        "CaTHeX-Production") != dropped.uncovered.end(),
              "CaTHeX-Production is reported uncovered after removing P05");
    }

    /* A repo no pack serves is reported, never silently covered. */
    std::vector<std::string> with_stray = repos;
    with_stray.push_back("not-a-real-repo-xyz");
    const cyber::domain::v2::RepoCoverage stray =
        cyber::domain::v2::compute_repo_coverage(catalog, with_stray);
    check(!stray.full(), "an unserved repo makes coverage incomplete");
    check(stray.uncovered.size() == 1 && stray.uncovered.front() == "not-a-real-repo-xyz",
          "the unserved repo is named in the report");

    /* A pack whose globs are emptied serves nothing: no implicit assignment. */
    CatalogV2 stripped = catalog;
    for (DomainPackV2& pack : stripped.packs) {
        if (pack.pack_id.rfind("P01", 0) == 0) pack.repo_globs.clear();
    }
    const cyber::domain::v2::RepoCoverage no_p01 =
        cyber::domain::v2::compute_repo_coverage(stripped, repos);
    check(!no_p01.full(), "clearing P01 globs drops coverage");

    /* Complete coverage never relaxes the rights gate: the GPL kernel pack
     * still cannot egress into a closed pack. */
    const DomainPackV2* p10 = find_pack(catalog, "P10");
    const DomainPackV2* p01 = find_pack(catalog, "P01");
    if (p10 != nullptr && p01 != nullptr) {
        const cyber::domain::v2::TransferAuthorization denied =
            cyber::domain::v2::authorize_transfer(*p10, *p01);
        check(coverage.full() && p10->rights_policy == CYBER_RIGHTS_COPYLEFT_GPL &&
                  !denied.allowed,
              "full coverage does not unblock GPL -> closed");
    }

    /* Live drift alarm: a new workspace repo that the inventory does not
     * classify fails the test instead of shrinking silently out of coverage. */
    std::error_code ec;
    if (fs::is_directory(workspace_root, ec)) {
        std::uint32_t live = 0;
        for (const fs::directory_entry& entry : fs::directory_iterator(workspace_root, ec)) {
            if (!entry.is_directory(ec)) continue;
            if (!looks_like_repo_root(entry.path())) continue;
            ++live;
            const std::string name = entry.path().filename().string();
            check(std::find(top_level.begin(), top_level.end(), name) != top_level.end(),
                  "workspace entry classified in the inventory: " + name);
        }
        check(live > 0, "live workspace discovery found repositories",
              std::to_string(live));
    } else {
        std::cout << "[NODATA] workspace root absent, live drift check skipped: "
                  << workspace_root << "\n";
    }
}

struct Case {
    const char* name;
    void (*run)();
};

const Case kCases[] = {
    {"parse_all_12", &case_parse_all_12},
    {"abi_backward_detection", &case_abi_backward_detection},
    {"block_gpl_into_closed", &case_block_gpl_into_closed},
    {"enforce_offline_fixture", &case_enforce_offline_fixture},
    {"no_host_insmod", &case_no_host_insmod},
    {"ro_toolchain_allowlist", &case_ro_toolchain_allowlist},
    {"landlock_read_confinement", &case_landlock_read_confinement},
    {"catch_pem_and_verso_key", &case_catch_pem_and_verso_key},
    {"discovery_excludes", &case_discovery_excludes},
    {"parent_dir_stray_write", &case_parent_dir_stray_write},
    {"struct_size_tamper", &case_struct_size_tamper},
    {"repo_coverage", &case_repo_coverage},
};

} // namespace

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--case" && i + 1 < argc) only = argv[++i];
    }
    bool matched = false;
    for (const Case& c : kCases) {
        if (!only.empty() && only != c.name) continue;
        matched = true;
        std::cout << "== case " << c.name << " ==\n";
        c.run();
    }
    if (!only.empty() && !matched) {
        std::cerr << "unknown case: " << only << "\n";
        return 2;
    }
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
