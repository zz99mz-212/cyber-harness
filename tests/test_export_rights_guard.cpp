/*
 * test_export_rights_guard.cpp - Plan 19 §2.4 / §6.5 / §7 / §9 closure proof.
 *
 * REQ-A19-06 / CW_A19_RIGHTS_NODATA_EXPORT: material whose rights are unknown,
 * absent, proprietary or copyleft-into-a-non-copyleft destination is refused
 * for Export, Pack and Train, with typed RED/NODATA states, a sealed
 * hash/provenance-bound manifest and canary/cut-wire cases each paired with a
 * matched control.  Production seams exercised:
 *
 *   - cyber::license::export_private_product: a quarantine file is refused and
 *     the destination tree stays absent; a clean bundle is published with a
 *     manifest/bundle SHA (matched control).
 *   - cyber::transfer::rights_gate_for_transfer: AGPL source into a closed
 *     target is refused; the same source into a GPL target is admitted.
 *   - cyber::fold::fold (`cyber workspace fold`): the strict export-purpose
 *     gate refuses an UnknownQuarantine repository that the use policy alone
 *     would have transferred, while a Permissive repository still folds.
 *   - cyber::workspace::WorkspaceIndexer::decide_export: the shipped workspace
 *     export gate composes the strict export_rights guard after the local-use
 *     policy, so an operator-owned UnknownQuarantine repo is refused with a
 *     typed NODATA while Permissive/OwnerAuthorized controls still admit.
 *
 * REQ-A19-04/05/10 / REQ-A19-03: measured resource bars on a bounded fixture -
 * peak RSS of an index child against the <=250 MiB steady-state bar, ledger
 * disk bytes, cross-run determinism (production digest), crash/restart
 * convergence to the clean digest, and incremental restart (0 re-indexed
 * files).  A bar that the bounded fixture cannot prove is reported NODATA,
 * never GREEN.
 */

#include "cyber/cleanroom_transfer.hpp"
#include "cyber/core.hpp"
#include "cyber/export_rights_guard.hpp"
#include "cyber/legacy_fold.hpp"
#include "cyber/license.hpp"
#include "cyber/plan19_budget.hpp"
#include "cyber/secret_scan.hpp"
#include "cyber/storage.hpp"
#include "cyber/workspace.hpp"
#include "cyber/workspace_index.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using cyber::export_rights::DestinationRights;
using cyber::export_rights::ExportEvidence;
using cyber::export_rights::ExportManifest;
using cyber::export_rights::ExportPurpose;
using cyber::export_rights::ExportVerdict;
using cyber::export_rights::MaterialRights;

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

/* --------------------------------------------------------------- plumbing */

const fs::path& scratch_root() {
    static const fs::path root = [] {
        std::error_code ec;
        const fs::path p = "/tmp/opencode/w13_plan19b/test_scratch";
        fs::remove_all(p, ec);
        fs::create_directories(p, ec);
        return p;
    }();
    return root;
}

fs::path case_dir(const std::string& tag) {
    static int counter = 0;
    const fs::path p =
        scratch_root() / (tag + "_" + std::to_string(::getpid()) + "_" + std::to_string(counter++));
    std::error_code ec;
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

void write_text(const fs::path& p, std::string_view text) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::string read_text(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

bool contains(std::string_view haystack, std::string_view needle) {
    return haystack.find(needle) != std::string_view::npos;
}

std::string sha(std::string_view text) { return cyber::core::sha256_hex(text); }

/* Scoped environment override for the LSP pool (the indexer must not try to
 * start a language server inside a test). */
struct ScopedEnv {
    std::string name;
    bool        had = false;
    std::string old;
    explicit ScopedEnv(const char* n) : name(n) {
        const char* v = std::getenv(n);
        had = v != nullptr;
        old = had ? v : "";
    }
    void set(std::string_view value) const { ::setenv(name.c_str(), std::string(value).c_str(), 1); }
    ~ScopedEnv() {
        if (had) ::setenv(name.c_str(), old.c_str(), 1);
        else ::unsetenv(name.c_str());
    }
};

uint64_t now_ms() {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

/* -------------------------------------------------------- guard: evidence */

ExportEvidence ok_evidence() {
    ExportEvidence e;
    e.repo_uid = "repo_control";
    e.material_id = "material_control";
    e.rights = MaterialRights::Permissive;
    e.licence = "MIT";
    e.operator_owned = true;
    e.attribution_present = true;
    e.content_sha256 = sha("control-content");
    e.provenance_sha256 = sha("control-provenance");
    return e;
}

/* ------------------------------------------------------- guard: the matrix */

bool test_guard_default_deny() {
    ExportEvidence quarantine = ok_evidence();
    quarantine.rights = MaterialRights::UnknownQuarantine;
    quarantine.licence = "";
    const ExportVerdict denied = cyber::export_rights::decide_export_rights(quarantine);
    CHECK(!denied.allowed, "operator-owned UnknownQuarantine was exportable");
    CHECK(denied.nodata() && denied.state == "NODATA:rights-unknown-quarantine",
          "unexpected quarantine state: " + denied.state);

    quarantine.export_eligible_claim = true;
    const ExportVerdict claimed = cyber::export_rights::decide_export_rights(quarantine);
    CHECK(!claimed.allowed && claimed.red() && claimed.state == "RED:rights-unknown-quarantine",
          "a quarantine export claim was not RED: " + claimed.state);

    const ExportVerdict control = cyber::export_rights::decide_export_rights(ok_evidence());
    CHECK(control.allowed && control.state == "ADMIT:Permissive",
          "matched control was refused: " + control.state);

    ExportEvidence proprietary = ok_evidence();
    proprietary.rights = MaterialRights::Proprietary;
    const ExportVerdict prop = cyber::export_rights::decide_export_rights(proprietary);
    CHECK(!prop.allowed && prop.nodata() && prop.state == "NODATA:rights-proprietary",
          "proprietary material was exportable: " + prop.state);

    ExportEvidence no_license = ok_evidence();
    no_license.rights = MaterialRights::NoLicense;
    no_license.licence = "";
    const ExportVerdict none = cyber::export_rights::decide_export_rights(no_license);
    CHECK(!none.allowed && none.state == "NODATA:no-rights-basis",
          "no-licence material was exportable: " + none.state);

    /* Every purpose refuses quarantine; Pack is the fold's purpose. */
    for (const ExportPurpose purpose : {ExportPurpose::Export, ExportPurpose::Pack,
                                        ExportPurpose::Train}) {
        const ExportVerdict v =
            cyber::export_rights::decide_export_rights(quarantine, purpose);
        CHECK(!v.allowed, std::string("quarantine admitted for ") +
                              cyber::export_rights::export_purpose_name(purpose));
    }
    return true;
}

bool test_guard_copyleft_boundary() {
    ExportEvidence agpl_label = ok_evidence();
    agpl_label.rights = MaterialRights::Permissive; /* the class lies; text wins */
    agpl_label.licence = "AGPL-3.0-only";
    const ExportVerdict closed = cyber::export_rights::decide_export(agpl_label);
    CHECK(!closed.allowed && closed.state == "NODATA:rights-copyleft-into-non-gpl-target",
          "AGPL label on a permissive row was not refused into a closed target: " +
              closed.state);

    const ExportVerdict gpl_target = cyber::export_rights::decide_export(
        agpl_label, ExportPurpose::Export, DestinationRights::CopyleftGpl);
    CHECK(gpl_target.allowed, "AGPL material was refused into a copyleft target: " +
                                  gpl_target.state);

    agpl_label.export_eligible_claim = true;
    const ExportVerdict claimed = cyber::export_rights::decide_export(agpl_label);
    CHECK(claimed.red(), "a claimed copyleft export into a closed target was not RED");

    ExportEvidence gpl = ok_evidence();
    gpl.rights = MaterialRights::CopyleftGpl;
    gpl.licence = "GPL-3.0-or-later";
    const ExportVerdict gpl_closed = cyber::export_rights::decide_export_rights(gpl);
    CHECK(!gpl_closed.allowed, "GPL material was exportable into a closed target");
    const ExportVerdict gpl_gpl = cyber::export_rights::decide_export_rights(
        gpl, ExportPurpose::Export, DestinationRights::CopyleftGpl);
    CHECK(gpl_gpl.allowed && contains(gpl_gpl.state, "copyleft-target"),
          "GPL material refused into a GPL target: " + gpl_gpl.state);
    return true;
}

bool test_guard_grant_and_attribution() {
    ExportEvidence owner = ok_evidence();
    owner.rights = MaterialRights::OwnerAuthorized;
    owner.attribution_present = false;
    const ExportVerdict no_grant = cyber::export_rights::decide_export_rights(owner);
    CHECK(!no_grant.allowed && no_grant.state == "NODATA:grant-missing",
          "owner-authorized export without a grant was admitted: " + no_grant.state);
    owner.owner_grant = true;
    const ExportVerdict with_grant = cyber::export_rights::decide_export_rights(owner);
    CHECK(with_grant.allowed, "owner-authorized export with a grant was refused");
    owner.owner_grant = false;
    const ExportVerdict pack = cyber::export_rights::decide_export_rights(
        owner, ExportPurpose::Pack);
    CHECK(pack.allowed, "owner-authorized pack was refused without a grant");

    ExportEvidence permissive = ok_evidence();
    permissive.attribution_present = false;
    const ExportVerdict no_attrib = cyber::export_rights::decide_export_rights(permissive);
    CHECK(!no_attrib.allowed && no_attrib.state == "NODATA:attribution-missing",
          "permissive export without attribution was admitted: " + no_attrib.state);
    const ExportVerdict pack_attrib = cyber::export_rights::decide_export_rights(
        permissive, ExportPurpose::Pack);
    CHECK(pack_attrib.allowed, "permissive pack was refused without attribution");
    return true;
}

bool test_guard_secret_and_provenance() {
    ExportEvidence secret = ok_evidence();
    secret.secret_findings = 3;
    const ExportVerdict refused = cyber::export_rights::decide_export(secret);
    CHECK(!refused.allowed && refused.red() &&
              refused.state == "RED:secret-material-present:3",
          "secret-bearing material was not RED: " + refused.state);

    ExportEvidence no_prov = ok_evidence();
    no_prov.provenance_sha256.clear();
    const ExportVerdict missing = cyber::export_rights::decide_export(no_prov);
    CHECK(!missing.allowed && missing.state == "NODATA:provenance-missing",
          "missing provenance was not NODATA: " + missing.state);

    ExportEvidence bad_content = ok_evidence();
    bad_content.content_sha256 = "not-a-sha";
    const ExportVerdict content = cyber::export_rights::decide_export(bad_content);
    CHECK(!content.allowed && content.state == "RED:content-sha-not-sha256",
          "malformed content digest was not RED: " + content.state);

    ExportEvidence bad_prov = ok_evidence();
    bad_prov.provenance_sha256 = "zz";
    const ExportVerdict prov = cyber::export_rights::decide_export(bad_prov);
    CHECK(!prov.allowed && prov.state == "RED:provenance-not-sha256",
          "malformed provenance digest was not RED: " + prov.state);

    const ExportVerdict control = cyber::export_rights::decide_export(ok_evidence());
    CHECK(control.allowed, "matched control was refused: " + control.state);
    return true;
}

bool test_guard_licence_never_loosens() {
    /* Quarantine is never upgraded by a permissive label. */
    ExportEvidence quarantine = ok_evidence();
    quarantine.rights = MaterialRights::UnknownQuarantine;
    quarantine.licence = "MIT";
    const ExportVerdict q = cyber::export_rights::decide_export_rights(quarantine);
    CHECK(!q.allowed && q.nodata(), "a permissive label upgraded quarantine: " + q.state);

    /* A copyleft label always escalates, even on an operator-owned row. */
    CHECK(cyber::export_rights::licence_obligation("AGPL-3.0", MaterialRights::Permissive) ==
              MaterialRights::CopyleftGpl,
          "AGPL label did not escalate to copyleft");
    CHECK(cyber::export_rights::licence_obligation("MIT", MaterialRights::CopyleftGpl) ==
              MaterialRights::CopyleftGpl,
          "a permissive label downgraded copyleft");
    CHECK(cyber::export_rights::licence_obligation("proprietary",
                                                   MaterialRights::Permissive) ==
              MaterialRights::Proprietary,
          "proprietary label was not detected");
    return true;
}

bool test_guard_parse_defaults() {
    CHECK(cyber::export_rights::parse_material_rights("") ==
              MaterialRights::UnknownQuarantine,
          "empty class did not default to quarantine");
    CHECK(cyber::export_rights::parse_material_rights("UnknownQuarantine") ==
              MaterialRights::UnknownQuarantine,
          "quarantine name did not parse");
    CHECK(cyber::export_rights::parse_material_rights("AGPL-3.0-only") ==
              MaterialRights::CopyleftGpl,
          "AGPL did not parse as copyleft");
    CHECK(cyber::export_rights::parse_material_rights("proprietary") ==
              MaterialRights::Proprietary,
          "proprietary did not parse");
    CHECK(cyber::export_rights::parse_material_rights("Permissive") ==
              MaterialRights::Permissive,
          "permissive did not parse");
    CHECK(cyber::export_rights::parse_material_rights("something-new") ==
              MaterialRights::UnknownQuarantine,
          "an unknown class was not quarantine");
    return true;
}

/* ----------------------------------------------------- guard: the manifest */

bool test_manifest_admits_only_allowed_and_is_deterministic() {
    std::vector<ExportEvidence> rows;
    rows.push_back(ok_evidence());

    ExportEvidence denied = ok_evidence();
    denied.material_id = "material_denied";
    denied.rights = MaterialRights::UnknownQuarantine;
    rows.push_back(denied);

    ExportEvidence secret = ok_evidence();
    secret.material_id = "material_secret";
    secret.secret_findings = 1;
    rows.push_back(secret);

    ExportEvidence no_prov = ok_evidence();
    no_prov.material_id = "material_no_prov";
    no_prov.provenance_sha256.clear();
    rows.push_back(no_prov);

    const ExportManifest m =
        cyber::export_rights::assemble_export_manifest(rows, ExportPurpose::Export);
    CHECK(m.state == "RED:export-refused", "manifest state: " + m.state);
    CHECK(m.admitted == 1, "admitted count: " + std::to_string(m.admitted));
    CHECK(m.refused_rights == 1, "refused_rights: " + std::to_string(m.refused_rights));
    CHECK(m.refused_secret == 1, "refused_secret: " + std::to_string(m.refused_secret));
    CHECK(m.refused_provenance == 1,
          "refused_provenance: " + std::to_string(m.refused_provenance));
    CHECK(m.entries.size() == 1 && m.entries.front().material_id == "material_control",
          "a refused material reached the manifest entries");
    CHECK(!contains(m.manifest_json, "control-content"),
          "manifest carried material text, not a digest");
    CHECK(cyber::export_rights::verify_export_manifest(m.manifest_json),
          "the assembled manifest did not verify");

    /* Determinism: input order never changes a byte. */
    std::reverse(rows.begin(), rows.end());
    const ExportManifest m2 =
        cyber::export_rights::assemble_export_manifest(rows, ExportPurpose::Export);
    CHECK(m2.manifest_sha256 == m.manifest_sha256,
          "manifest digest depends on input order");
    CHECK(m2.manifest_json == m.manifest_json, "manifest bytes depend on input order");

    /* A NODATA-only set is not a pass. */
    std::vector<ExportEvidence> only_quarantine{denied};
    const ExportManifest nodata = cyber::export_rights::assemble_export_manifest(
        only_quarantine, ExportPurpose::Pack);
    CHECK(nodata.state == "NODATA:no-admissible-material",
          "no admissible material was not NODATA: " + nodata.state);
    return true;
}

bool test_manifest_tamper_rejected() {
    std::vector<ExportEvidence> rows{ok_evidence()};
    const ExportManifest m =
        cyber::export_rights::assemble_export_manifest(rows, ExportPurpose::Export);
    CHECK(m.ok(), "single admissible material did not PASS: " + m.state);
    CHECK(cyber::export_rights::verify_export_manifest(m.manifest_json),
          "sealed manifest did not verify");

    std::string tampered = m.manifest_json;
    const std::size_t at = tampered.find("control-content");
    const std::size_t digest_at = tampered.find(m.entries.front().content_sha256);
    CHECK(at == std::string::npos && digest_at != std::string::npos,
          "could not locate the content digest to tamper with");
    tampered[digest_at] = tampered[digest_at] == '0' ? '1' : '0';
    CHECK(!cyber::export_rights::verify_export_manifest(tampered),
          "a tampered manifest still verified");

    std::string truncated = m.manifest_json.substr(0, m.manifest_json.size() - 5);
    CHECK(!cyber::export_rights::verify_export_manifest(truncated),
          "a truncated manifest still verified");
    return true;
}

/* ------------------------------------------------- production seam: spinout */

struct SpinCase {
    fs::path                      src;
    fs::path                      out;
    cyber::license::SpinoutReport report;
};

SpinCase spin_case(const fs::path& work, const std::string& name,
                   const std::string& manifest_json,
                   const std::vector<std::pair<std::string, std::string>>& files) {
    SpinCase c;
    c.src = work / name / "src";
    c.out = work / name / "out";
    for (const auto& [rel, content] : files) write_text(c.src / rel, content);
    if (!manifest_json.empty()) {
        write_text(c.src / ".cyber" / "rights_manifest.json", manifest_json);
    }
    cyber::license::SpinoutConfig cfg;
    cfg.enforce_private_only = true;
    c.report = cyber::license::export_private_product(c.src.string(), c.out.string(), cfg);
    return c;
}

bool test_spinout_export_refusal_and_control() {
    const fs::path work = case_dir("spinout");
    const std::string manifest =
        R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",)"
        R"("entries":[{"path":"include/bad.cpp","rights":"UnknownQuarantine"}]})";

    /* Canary: one quarantine file refuses the whole bundle; no byte survives. */
    const SpinCase bad = spin_case(work, "quarantine", manifest,
                                   {{"include/good.cpp", "int good() { return 1; }\n"},
                                    {"include/bad.cpp", "int bad() { return 2; }\n"}});
    CHECK(!bad.report.success, "a quarantine bundle was exported");
    CHECK(bad.report.error_code == "SUP09_QUARANTINE_DENY",
          "unexpected refusal code: " + bad.report.error_code);
    CHECK(bad.report.files_copied == 0, "a refused export copied files");
    CHECK(!fs::exists(bad.out), "a refused export left a published bundle");
    const std::string receipt = read_text(fs::path(bad.out.string() + ".receipt.json"));
    CHECK(contains(receipt, "\"allowed\":false"), "refusal receipt is not allowed=false");
    CHECK(contains(receipt, "RED:quarantine-export"), "refusal receipt has no RED reason");

    /* Matched control: the same tree without the quarantine file publishes. */
    const SpinCase good = spin_case(work, "clean",
                                    R"({"schema":"sup09-rights-manifest.v1",)"
                                    R"("default_rights":"OwnerAuthorized","entries":[]})",
                                    {{"include/good.cpp", "int good() { return 1; }\n"}});
    CHECK(good.report.success, "clean bundle refused: " + good.report.error_code +
                                   " " + good.report.detail);
    CHECK(fs::exists(good.out), "clean bundle was not published");
    CHECK(!good.report.manifest_sha256.empty() && !good.report.bundle_sha256.empty(),
          "clean bundle has no manifest/bundle binding");
    const std::string ok_receipt = read_text(good.out / ".cyber" / "SPINOUT_RECEIPT.json");
    CHECK(contains(ok_receipt, "\"allowed\":true"), "success receipt is not allowed=true");
    CHECK(contains(ok_receipt, good.report.bundle_sha256),
          "success receipt does not bind the bundle sha");

    /* AGPL/copyleft into a closed target is refused at the same boundary. */
    const std::string copyleft_manifest =
        std::string(R"({"schema":"sup09-rights-manifest.v2","default_rights":"OwnerAuthorized",)"
                    R"("target_license":"proprietary","strict_attribution":true,)"
                    R"("entries":[{"path":"include/gpl","rights":"CopyleftGpl",)"
                    R"("license":"AGPL-3.0-only","source_uri":"https://example.invalid/agpl",)"
                    R"("sha256":")") +
        std::string(64, 'a') + R"("}]})";
    const SpinCase copyleft =
        spin_case(work, "copyleft", copyleft_manifest,
                  {{"include/gpl/thing.cpp", "int copyleft_thing() { return 3; }\n"}});
    CHECK(!copyleft.report.success, "AGPL material was exported into a closed target");
    CHECK(copyleft.report.error_code == "SUP09_COPYLEFT_BOUNDARY",
          "unexpected copyleft refusal code: " + copyleft.report.error_code);
    CHECK(!fs::exists(copyleft.out), "a copyleft refusal left a published bundle");
    return true;
}

/* -------------------------------------------- production seam: transfer */

bool test_transfer_rights_gate() {
    const auto agpl_closed =
        cyber::transfer::rights_gate_for_transfer("AGPL-3.0-only",
                                                 cyber::transfer::TargetRights::Closed);
    CHECK(!agpl_closed.has_value(), "AGPL transfer into a closed target was admitted");
    CHECK(contains(agpl_closed.error(), "rights-denied"),
          "unexpected AGPL refusal: " + agpl_closed.error());

    const auto agpl_gpl =
        cyber::transfer::rights_gate_for_transfer("CopyleftGpl",
                                                 cyber::transfer::TargetRights::CopyleftGpl);
    CHECK(agpl_gpl.has_value(), "copyleft transfer into a GPL target was refused: " +
                                    (agpl_gpl ? "" : agpl_gpl.error()));

    const auto quarantine = cyber::transfer::rights_gate_for_class("UnknownQuarantine");
    CHECK(!quarantine.has_value(), "quarantine transfer was admitted");

    const auto permissive = cyber::transfer::rights_gate_for_class("Permissive");
    CHECK(permissive.has_value(), "permissive transfer was refused");
    return true;
}

/* ------------------------------------------ production seam: concept fold */

bool exec_sql(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    const bool ok = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) == SQLITE_OK;
    if (err != nullptr) sqlite3_free(err);
    return ok;
}

struct FoldRepo {
    std::string uid;
    std::string rights;
    std::string rel = "src/thing.cpp";
    std::string qname = "folded_thing";
};

bool build_fold_db(const fs::path& db_path, const fs::path& root,
                   const std::vector<FoldRepo>& repos) {
    std::error_code ec;
    fs::create_directories(root, ec);
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(db_path.string().c_str(), &db,
                       SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        return false;
    }
    bool ok = exec_sql(db,
                       "CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL,"
                       " rights TEXT NOT NULL, privacy TEXT NOT NULL DEFAULT 'LocalOnly')");
    ok = ok && exec_sql(db,
                        "CREATE TABLE files(repo_uid TEXT NOT NULL, rel_path TEXT NOT NULL,"
                        " size INTEGER NOT NULL DEFAULT 0, mtime_ns INTEGER NOT NULL,"
                        " alloc_bytes INTEGER NOT NULL DEFAULT 0,"
                        " sha256 TEXT NOT NULL DEFAULT '', language TEXT NOT NULL,"
                        " parse_state TEXT NOT NULL DEFAULT 'parsed',"
                        " PRIMARY KEY(repo_uid, rel_path))");
    ok = ok && exec_sql(db,
                        "CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY,"
                        " repo_uid TEXT NOT NULL, unit_id TEXT NOT NULL DEFAULT '',"
                        " language TEXT NOT NULL, usr TEXT NOT NULL DEFAULT '',"
                        " qname TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'function',"
                        " file TEXT NOT NULL, line INTEGER NOT NULL DEFAULT 0,"
                        " signature_sha TEXT NOT NULL DEFAULT '')");
    for (const FoldRepo& r : repos) {
        const fs::path repo_root = root / r.uid;
        write_text(repo_root / r.rel,
                   "#include <cstdint>\nint " + r.qname + "(int x) { return x + 7; }\n");
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db, "INSERT INTO repos(repo_uid, root_path, rights) VALUES(?,?,?)",
                          -1, &st, nullptr);
        sqlite3_bind_text(st, 1, r.uid.c_str(), -1, SQLITE_TRANSIENT);
        const std::string root_str = repo_root.string();
        sqlite3_bind_text(st, 2, root_str.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, r.rights.c_str(), -1, SQLITE_TRANSIENT);
        ok = sqlite3_step(st) == SQLITE_DONE && ok;
        sqlite3_finalize(st);

        sqlite3_prepare_v2(db,
                          "INSERT INTO files(repo_uid, rel_path, mtime_ns, language)"
                          " VALUES(?,?,?,?)",
                          -1, &st, nullptr);
        sqlite3_bind_text(st, 1, r.uid.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, r.rel.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 3, 1000);
        sqlite3_bind_text(st, 4, "cpp", -1, SQLITE_TRANSIENT);
        ok = sqlite3_step(st) == SQLITE_DONE && ok;
        sqlite3_finalize(st);

        sqlite3_prepare_v2(db,
                          "INSERT INTO symbols(symbol_uid, repo_uid, language, qname, file)"
                          " VALUES(?,?,?,?,?)",
                          -1, &st, nullptr);
        const std::string sym = r.uid + ":sym:0";
        sqlite3_bind_text(st, 1, sym.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, r.uid.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, "cpp", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, r.qname.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, r.rel.c_str(), -1, SQLITE_TRANSIENT);
        ok = sqlite3_step(st) == SQLITE_DONE && ok;
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return ok;
}

bool concepts_from(const std::vector<cyber::fold::LegacyConcept>& v, const std::string& repo) {
    return std::any_of(v.begin(), v.end(),
                       [&repo](const cyber::fold::LegacyConcept& c) { return c.repo == repo; });
}

bool test_fold_pack_gate() {
    const fs::path dir = case_dir("fold");
    const fs::path db = dir / "ws.db";
    const fs::path root = dir / "repos";
    const std::vector<FoldRepo> repos{{"repo_permissive", "Permissive", "src/thing.cpp",
                                       "folded_thing"},
                                      {"repo_quarantine", "UnknownQuarantine",
                                       "src/quarantine_memory.cpp", "quarantined_memory_fn"}};
    CHECK(build_fold_db(db, root, repos), "could not build the fold ledger");

    /* Before: the use policy alone admits the quarantine repo for Transfer,
     * because it is present locally.  This is the pre-guard verdict. */
    cyber::workspace::RepoEntry entry;
    entry.repo_uid = "repo_quarantine";
    entry.root_path = (root / "repo_quarantine").string();
    entry.rights = cyber::workspace::RightsClass::UnknownQuarantine;
    entry.present = true;
    CHECK(cyber::workspace::decide_use(cyber::workspace::basis_for(entry),
                                      cyber::workspace::UsePurpose::Transfer) ==
              cyber::workspace::RightsDecision::Allow,
          "the use policy no longer admits a present repo for Transfer; "
          "the before/after premise changed");

    cyber::fold::FoldOptions opts;
    opts.workspace_db = db.string();
    opts.require_rights = true;
    std::string err;
    const auto strict = cyber::fold::fold(opts, &err);
    CHECK(!strict.empty(), "the strict fold produced nothing");
    CHECK(concepts_from(strict, "repo_permissive"),
          "the permissive repo was dropped by the strict fold");
    CHECK(!concepts_from(strict, "repo_quarantine"),
          "the quarantine repo was packed into project memory");
    CHECK(contains(err, "rights-gate:1"), "the rights gate was not reported: " + err);

    /* Matched control: without the requirement the concepts still flow, but
     * every one of them carries the typed NODATA and rights_ok=false. */
    opts.require_rights = false;
    err.clear();
    const auto relaxed = cyber::fold::fold(opts, &err);
    bool saw_quarantine = false;
    bool saw_typed_nodata = false;
    for (const auto& c : relaxed) {
        if (c.repo != "repo_quarantine") continue;
        saw_quarantine = true;
        if (!c.rights_ok) saw_typed_nodata = true;
        for (const auto& e : c.evidence) {
            if (contains(e, "NODATA:rights-unknown-quarantine")) saw_typed_nodata = true;
        }
    }
    CHECK(saw_quarantine, "the relaxed fold lost the quarantine repo entirely");
    CHECK(saw_typed_nodata, "the quarantine concept is not marked rights NODATA");
    return true;
}

/* ------------------------------- production seam: workspace export (read-only) */

bool sqlite_scalar(const fs::path& db, const std::string& sql, std::string* out) {
    sqlite3* h = nullptr;
    if (sqlite3_open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (h != nullptr) sqlite3_close(h);
        return false;
    }
    sqlite3_stmt* st = nullptr;
    bool ok = false;
    if (sqlite3_prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st != nullptr &&
        sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char* t = sqlite3_column_text(st, 0);
        if (out != nullptr) {
            *out = t == nullptr ? std::string()
                                : std::string(reinterpret_cast<const char*>(t),
                                              static_cast<size_t>(sqlite3_column_bytes(st, 0)));
        }
        ok = true;
    }
    if (st != nullptr) sqlite3_finalize(st);
    sqlite3_close(h);
    return ok;
}

bool test_workspace_export_gate_observed() {
    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");
    const fs::path dir = case_dir("ws_export");
    const fs::path root = dir / "root";
    const fs::path db = dir / "ws.sqlite";
    write_text(root / "clean" / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(clean)\n");
    write_text(root / "clean" / "LICENSE",
               "MIT License\n\nPermission is hereby granted, free of charge, to any person\n");
    write_text(root / "clean" / "src" / "ok.cpp", "int ok_fn() { return 0; }\n");
    write_text(root / "quarantine" / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(quarantine)\n");
    write_text(root / "quarantine" / "src" / "unknown.cpp",
               "int unknown_fn() { return 1; }\n");

    std::map<std::string, std::string> rights_by_uid;
    std::map<std::string, std::string> path_by_uid;
    {
        cyber::workspace::WorkspaceIndexer idx(db);
        const cyber::workspace::IndexResult r =
            idx.index(root, cyber::workspace::IndexLimits{});
        CHECK(!r.truncated, "workspace index truncated: " + r.reason);
        CHECK(r.repos_indexed == 2, "expected 2 indexed repos, got " +
                                       std::to_string(r.repos_indexed));
        sqlite3* h = nullptr;
        CHECK(sqlite3_open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) ==
                  SQLITE_OK,
              "could not open the workspace ledger");
        sqlite3_stmt* st = nullptr;
        CHECK(sqlite3_prepare_v2(h, "SELECT repo_uid, root_path, rights FROM repos", -1, &st,
                                 nullptr) == SQLITE_OK,
              "could not read repos");
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string uid =
                reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
            rights_by_uid[uid] = reinterpret_cast<const char*>(sqlite3_column_text(st, 2));
            path_by_uid[uid] = reinterpret_cast<const char*>(sqlite3_column_text(st, 1));
        }
        sqlite3_finalize(st);
        sqlite3_close(h);
    }
    CHECK(rights_by_uid.size() == 2, "expected 2 repo rows");

    std::string clean_uid;
    std::string quarantine_uid;
    for (const auto& [uid, rights] : rights_by_uid) {
        if (contains(path_by_uid[uid], "quarantine")) quarantine_uid = uid;
        if (contains(path_by_uid[uid], "clean")) clean_uid = uid;
    }
    CHECK(!clean_uid.empty() && !quarantine_uid.empty(), "could not identify repo rows");
    CHECK(rights_by_uid[clean_uid] == "Permissive",
          "clean repo rights: " + rights_by_uid[clean_uid]);
    CHECK(rights_by_uid[quarantine_uid] == "UnknownQuarantine",
          "quarantine repo rights: " + rights_by_uid[quarantine_uid]);

    cyber::workspace::WorkspaceIndexer idx(db);
    cyber::workspace::RepoEntry clean;
    clean.repo_uid = clean_uid;
    clean.root_path = path_by_uid[clean_uid];
    clean.rights = cyber::workspace::RightsClass::Permissive;
    clean.present = true;

    cyber::workspace::RepoEntry quarantine;
    quarantine.repo_uid = quarantine_uid;
    quarantine.root_path = path_by_uid[quarantine_uid];
    quarantine.rights = cyber::workspace::RightsClass::UnknownQuarantine;
    quarantine.present = true;

    const auto clean_decision = idx.decide_export(clean);
    const auto quarantine_decision = idx.decide_export(quarantine);
    CHECK(clean_decision.allowed, "the clean repo was denied export: " + clean_decision.reason);
    /* CW_A19_RIGHTS_NODATA_EXPORT: the strict export gate refuses an
     * operator-owned UnknownQuarantine repo even though the local-use policy
     * admits it for indexing/local purposes. */
    CHECK(!quarantine_decision.allowed,
          "workspace decide_export admitted an UnknownQuarantine repo");
    CHECK(quarantine_decision.reason.find("rights-unknown-quarantine") != std::string::npos,
          "quarantine refusal is not typed: " + quarantine_decision.reason);
    CHECK(cyber::workspace::decide_repo_use(quarantine,
                                            cyber::workspace::UsePurpose::LocalIndex) ==
              cyber::workspace::RightsDecision::Allow,
          "strict export gate changed the local indexing policy");
    for (const auto purpose : {cyber::workspace::UsePurpose::Export,
                               cyber::workspace::UsePurpose::Pack,
                               cyber::workspace::UsePurpose::Train,
                               cyber::workspace::UsePurpose::Publish}) {
        const auto denied = idx.decide_export(quarantine, purpose);
        CHECK(!denied.allowed, "quarantine admitted for purpose");
    }
    std::printf("MEASURED workspace_decide_export clean_allowed=%d quarantine_allowed=%d "
                "reason=%s\n",
                clean_decision.allowed ? 1 : 0, quarantine_decision.allowed ? 1 : 0,
                quarantine_decision.reason.c_str());
    return true;
}

/* ------------------------------------------------ Plan 19 §7.3 budget math */

bool test_bytes_per_day_accounting() {
    using namespace cyber::workspace;
    BytesPerDayInputs in;
    in.changed_source_bytes = 1000;
    in.hash_parse_passes = 2;
    in.new_unique_chunk_bytes = 500;
    in.ledger_growth_bytes = 200;
    in.retained_generation_bytes = 100;
    in.gc_reclaimed_bytes = 300;
    in.source_bytes = 1'000'000;
    in.window_seconds = 86400;
    const BytesPerDayReport r = account_bytes_per_day(in);
    CHECK(r.gross_bytes == 2800, "gross bytes mismatch");
    CHECK(r.net_bytes == 2500, "net bytes mismatch");
    CHECK(r.state == "MEASURED:bytes-per-day", "unexpected budget state: " + r.state);
    CHECK(r.ceiling_state == "UNDER:model-1pct", "unexpected ceiling: " + r.ceiling_state);
    CHECK(r.under_model_one_percent, "2500 bytes/day should be under 1% of 1 MB");
    CHECK(r.bytes_per_day > 2499.0 && r.bytes_per_day < 2501.0, "bytes/day mismatch");

    /* Continuous-rate extrapolation from a 100 s measured window. */
    in.window_seconds = 100;
    const BytesPerDayReport rate = account_bytes_per_day(in);
    CHECK(rate.bytes_per_day > 2'159'999.0 && rate.bytes_per_day < 2'160'001.0,
          "rate extrapolation mismatch");
    CHECK(rate.ceiling_state == "OVER:model-1pct", "rate should exceed model ceiling");

    /* Typed absence, never a zero-filled pass. */
    in.window_seconds = 0;
    CHECK(account_bytes_per_day(in).state == "NODATA:window-missing",
          "zero window was not NODATA");
    in.window_seconds = 86400;
    in.source_bytes = 0;
    CHECK(account_bytes_per_day(in).ceiling_state == "NODATA:source-bytes-missing",
          "zero source baseline was not NODATA");
    in.source_bytes = 1'000'000;
    in.gc_reclaimed_bytes = 999999;
    CHECK(account_bytes_per_day(in).net_bytes == 0, "reclaim underflowed net bytes");
    return true;
}

/* ----------------------------------------- Plan 19 §3.3 / REQ-A19-18 dedupe */

std::string sqlite_text_value(const fs::path& db, const std::string& sql) {
    sqlite3* h = nullptr;
    if (sqlite3_open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (h != nullptr) sqlite3_close(h);
        return {};
    }
    sqlite3_stmt* st = nullptr;
    std::string out;
    if (sqlite3_prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st != nullptr &&
        sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char* t = sqlite3_column_text(st, 0);
        if (t != nullptr) {
            out.assign(reinterpret_cast<const char*>(t),
                       static_cast<size_t>(sqlite3_column_bytes(st, 0)));
        }
    }
    if (st != nullptr) sqlite3_finalize(st);
    sqlite3_close(h);
    return out;
}

bool sqlite_exec_text(const fs::path& db, const std::string& sql) {
    sqlite3* h = nullptr;
    if (sqlite3_open_v2(db.string().c_str(), &h, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) {
        if (h != nullptr) sqlite3_close(h);
        return false;
    }
    char* err = nullptr;
    const bool ok = sqlite3_exec(h, sql.c_str(), nullptr, nullptr, &err) == SQLITE_OK;
    if (err != nullptr) sqlite3_free(err);
    sqlite3_close(h);
    return ok;
}

bool test_dedupe_reclaim() {
    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");
    ScopedEnv payload("CYBER_WS_PAYLOAD_STORE");
    payload.set("1");
    const fs::path dir = case_dir("dedupe_reclaim");
    const fs::path root = dir / "ws";
    const fs::path db = dir / "ws.sqlite";
    auto write_repo = [&](const std::string& name, bool unique) {
        const fs::path repo = root / name;
        write_text(repo / "CMakeLists.txt",
                   "cmake_minimum_required(VERSION 3.25)\nproject(" + name + ")\n");
        write_text(repo / "LICENSE",
                   "MIT License\nPermission is hereby granted, free of charge, to any person\n");
        for (int i = 0; i < 4; ++i) {
            std::string body = "// " + (unique ? name : std::string("shared")) + " file " +
                               std::to_string(i) + "\n";
            body += std::string("int ") + (unique ? "unique_" : "shared_") +
                    std::to_string(i) + "(int x) { return x * " + std::to_string(i + 2) +
                    "; }\n";
            body += std::string(4000, static_cast<char>('a' + (i % 26)));
            write_text(repo / "src" / ("f" + std::to_string(i) + ".cpp"), body);
        }
    };
    write_repo("dup_a", false);
    write_repo("dup_b", false);
    write_repo("uniq", true);

    {
        cyber::workspace::WorkspaceIndexer idx(db);
        const cyber::workspace::IndexResult r =
            idx.index(root, cyber::workspace::IndexLimits{});
        CHECK(!r.truncated, "dedupe fixture index truncated: " + r.reason);
        CHECK(r.repos_indexed == 3, "expected 3 repos, got " +
                                        std::to_string(r.repos_indexed));
    }
    const uint64_t new_chunks = std::stoull(sqlite_text_value(db, "SELECT value FROM meta WHERE key='chunks:new'"));
    const uint64_t dedup_hits = std::stoull(sqlite_text_value(db, "SELECT value FROM meta WHERE key='chunks:dedup-hits'"));
    const uint64_t payload_bytes = std::stoull(sqlite_text_value(db, "SELECT value FROM meta WHERE key='chunks:payload-bytes'"));
    const uint64_t live_blobs = std::stoull(sqlite_text_value(db, "SELECT value FROM meta WHERE key='chunks:live-blobs'"));
    CHECK(dedup_hits > 0, "duplicate trees did not hit the chunk store dedupe path");
    CHECK(new_chunks < 3 * 6, "new chunks should be fewer than total files: " +
                                  std::to_string(new_chunks));
    CHECK(live_blobs > 0 && payload_bytes > 0, "payload store empty");

    /* Duplicate-tree mass is measured by the production dedupe command. */
    CHECK(cyber::workspace::run_workspace_dedupe(db.string(), true) == 0,
          "dedupe --apply failed");
    const uint64_t groups = std::stoull(sqlite_text_value(db, "SELECT value FROM meta WHERE key='dedupe:groups'"));
    const uint64_t reclaimable = std::stoull(sqlite_text_value(db, "SELECT value FROM meta WHERE key='dedupe:reclaimable_apparent'"));
    const std::string receipt = sqlite_text_value(db, "SELECT value FROM meta WHERE key='dedupe:receipt_sha'");
    CHECK(groups > 0, "dedupe found no cross-repo duplicate group");
    CHECK(reclaimable > 0, "dedupe reported no reclaimable bytes");
    CHECK(receipt.size() == 64, "dedupe receipt is not a sha256");

    /* Remove one unique-content repo from the ledger, then GC must reclaim its
     * payload chunks and leave zero orphans on the subsequent dry-run. */
    const std::string uniq_uid =
        sqlite_text_value(db, "SELECT repo_uid FROM repos WHERE root_path LIKE '%/uniq'");
    CHECK(!uniq_uid.empty(), "unique repo row missing");
    const std::string uniq_sha =
        sqlite_text_value(db, "SELECT sha256 FROM files WHERE repo_uid='" + uniq_uid +
                                  "' AND sha256<>'' LIMIT 1");
    CHECK(uniq_sha.size() == 64, "unique repo sha missing");
    uint64_t store_before = 0;
    {
        cyber::storage::ChunkStore store(db.string() + ".chunks");
        store_before = store.allocated_bytes();
        CHECK(store.contains(uniq_sha), "unique blob not stored");
    }
    CHECK(sqlite_exec_text(db, "DELETE FROM repos WHERE repo_uid='" + uniq_uid + "'"),
          "could not delete repo row");
    CHECK(cyber::workspace::run_workspace_gc(db.string(), true, false) == 0,
          "gc --apply failed");
    uint64_t store_after = 0;
    uint64_t orphan_chunks = 1;
    uint64_t orphan_manifests = 1;
    {
        cyber::storage::ChunkStore store(db.string() + ".chunks");
        store_after = store.allocated_bytes();
        CHECK(!store.contains(uniq_sha), "gc did not reclaim the removed unique blob");
        const auto dry = store.gc(0, true);
        orphan_chunks = dry.chunks_removed;
        orphan_manifests = dry.manifests_removed;
    }
    CHECK(store_after < store_before, "gc did not reduce allocated payload bytes");
    CHECK(orphan_chunks == 0 && orphan_manifests == 0,
          "orphan chunks/manifests remain after gc: " + std::to_string(orphan_chunks) +
              "/" + std::to_string(orphan_manifests));
    std::printf("MEASURED dedupe_reclaim new_chunks=%llu dedup_hits=%llu live_blobs=%llu "
                "payload_bytes=%llu groups=%llu reclaimable_apparent=%llu "
                "store_before=%llu store_after=%llu orphan_chunks=%llu\n",
                static_cast<unsigned long long>(new_chunks),
                static_cast<unsigned long long>(dedup_hits),
                static_cast<unsigned long long>(live_blobs),
                static_cast<unsigned long long>(payload_bytes),
                static_cast<unsigned long long>(groups),
                static_cast<unsigned long long>(reclaimable),
                static_cast<unsigned long long>(store_before),
                static_cast<unsigned long long>(store_after),
                static_cast<unsigned long long>(orphan_chunks));
    return true;
}

/* ------------------------------------------------------------ resource bars */

/* Address-space capping is skipped under ASan: the sanitizer reserves a huge
 * shadow range and refuses to run under RLIMIT_AS ("Failed to mmap"). */
#if defined(__SANITIZE_ADDRESS__)
constexpr bool kAsanInstrumented = true;
#else
constexpr bool kAsanInstrumented = false;
#endif

struct RunMeasure {
    bool        ok = false;
    bool        mid_run_kill = false;
    int         exit_code = -1;
    int         term_signal = 0;
    long        maxrss_kib = 0;
    double      cpu_s = 0.0;
    double      wall_s = 0.0;
    std::string digest;
};

fs::path build_index_fixture(const fs::path& root, int repos, int files_per_repo) {
    for (int r = 0; r < repos; ++r) {
        const fs::path repo = root / ("repo" + std::to_string(r));
        write_text(repo / "CMakeLists.txt",
                   "cmake_minimum_required(VERSION 3.25)\nproject(fixture" +
                       std::to_string(r) + ")\n");
        write_text(repo / "LICENSE",
                   "MIT License\n\nPermission is hereby granted, free of charge, to any person\n");
        for (int f = 0; f < files_per_repo; ++f) {
            std::string body = "#include <cstdint>\n#include <string>\n\n";
            body += "namespace repo" + std::to_string(r) + " {\n";
            for (int k = 0; k < 8; ++k) {
                body += "int fn_" + std::to_string(f) + "_" + std::to_string(k) +
                        "(int x) { return x + " + std::to_string(k) + "; }\n";
            }
            body += "} // namespace\n";
            write_text(repo / "src" / ("file" + std::to_string(f) + ".cpp"), body);
        }
    }
    return root;
}

/* Runs one index in a child so ru_maxrss is the index's own peak and not the
 * test process's history.  kill_when_files >= 0 sends SIGKILL once that many
 * file rows exist (the crash case). */
RunMeasure run_index(const fs::path& root, const fs::path& db, int kill_when_files = -1,
                     bool cap_address_space = false) {
    RunMeasure m;
    const auto t0 = std::chrono::steady_clock::now();
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::setenv("CYBER_LSP_DISABLE", "1", 1);
        if (cap_address_space && !kAsanInstrumented) {
            rlimit limit{};
            limit.rlim_cur = 1024ull * 1024ull * 1024ull; /* 1 GiB address space */
            limit.rlim_max = limit.rlim_cur;
            (void)::setrlimit(RLIMIT_AS, &limit);
        }
        int code = 0;
        try {
            cyber::workspace::WorkspaceIndexer idx(db);
            const cyber::workspace::IndexResult r =
                idx.index(root, cyber::workspace::IndexLimits{});
            const std::string digest = idx.digest();
            write_text(db.string() + ".digest", digest);
            code = r.truncated ? 3 : 0;
        } catch (...) {
            code = 5;
        }
        ::_exit(code);
    }
    if (kill_when_files >= 0) {
        bool killed = false;
        for (int i = 0; i < 4000 && !killed; ++i) {
            ::usleep(2000);
            std::string count;
            if (sqlite_scalar(db, "SELECT COUNT(*) FROM files", &count) && !count.empty() &&
                std::stoll(count) >= kill_when_files) {
                ::kill(pid, SIGKILL);
                killed = true;
            }
        }
        if (!killed) ::kill(pid, SIGKILL);
    }
    int status = 0;
    rusage usage{};
    if (::wait4(pid, &status, 0, &usage) == pid) {
        m.maxrss_kib = usage.ru_maxrss; /* KiB on Linux */
        m.cpu_s = static_cast<double>(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) +
                  static_cast<double>(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
        if (WIFEXITED(status)) m.exit_code = WEXITSTATUS(status);
        if (WIFSIGNALED(status)) m.term_signal = WTERMSIG(status);
    }
    m.wall_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    m.digest = read_text(db.string() + ".digest");
    m.ok = m.term_signal == 0 && m.exit_code == 0 && !m.digest.empty();
    if (kill_when_files >= 0) {
        std::string count;
        m.mid_run_kill = sqlite_scalar(db, "SELECT COUNT(*) FROM files", &count) &&
                         !count.empty() && std::stoll(count) > 0;
    }
    return m;
}

bool test_memory_bar() {
    const fs::path dir = case_dir("bar_memory");
    const fs::path root = build_index_fixture(dir / "ws", 20, 40);
    const fs::path db = dir / "index.sqlite";
    const RunMeasure run = run_index(root, db, -1, /*cap_address_space=*/true);
    CHECK(run.ok, "index child failed: exit=" + std::to_string(run.exit_code) +
                      " sig=" + std::to_string(run.term_signal));
    constexpr long kBarMiB = 250; /* Plan 19 §7.1 steady-state bar */
    const long bar_kib = kBarMiB * 1024;
    if (kAsanInstrumented) {
        /* ASan redzones/quarantine are not the shipped memory envelope: the
         * bar is measured on the release build only. */
        std::printf("MEASURED index_maxrss_kib=%ld bar_kib=%ld state=NODATA:asan-instrumented\n",
                    run.maxrss_kib, bar_kib);
        CHECK(run.maxrss_kib > 0, "index child reported no peak RSS");
        return true;
    }
    std::printf("MEASURED index_maxrss_kib=%ld bar_kib=%ld wall_s=%.3f cpu_s=%.3f "
                "avg_cores=%.3f\n",
                run.maxrss_kib, bar_kib, run.wall_s, run.cpu_s,
                run.wall_s > 0 ? run.cpu_s / run.wall_s : 0.0);
    CHECK(run.maxrss_kib > 0 && run.maxrss_kib <= bar_kib,
          "index peak RSS " + std::to_string(run.maxrss_kib) + " KiB exceeds " +
              std::to_string(bar_kib) + " KiB");
    return true;
}

bool test_disk_bar() {
    const fs::path dir = case_dir("bar_disk");
    const fs::path root = build_index_fixture(dir / "ws", 10, 20);
    const fs::path db = dir / "index.sqlite";
    const RunMeasure run = run_index(root, db);
    CHECK(run.ok, "index child failed");
    uint64_t source_bytes = 0;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(root, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (it->is_regular_file(ec)) source_bytes += it->file_size(ec);
    }
    uint64_t ledger_bytes = 0;
    for (const char* suffix : {"", "-wal", "-shm"}) {
        const fs::path p = db.string() + suffix;
        if (fs::exists(p, ec)) ledger_bytes += fs::file_size(p, ec);
    }
    const double ratio =
        source_bytes == 0 ? 0.0 : static_cast<double>(ledger_bytes) / source_bytes;
    std::printf("MEASURED ledger_bytes=%llu source_bytes=%llu ratio=%.3f\n",
                static_cast<unsigned long long>(ledger_bytes),
                static_cast<unsigned long long>(source_bytes), ratio);
    /* Hard bar: the Plan 19 storage target (250 GiB).  The ratio is reported,
     * not asserted: the bytes/day budget is MODEL until a long run calibrates it. */
    CHECK(ledger_bytes <= (250ull << 30), "ledger exceeded the 250 GiB storage target");
    CHECK(ledger_bytes > 0, "ledger is empty");
    return true;
}

bool test_determinism() {
    const fs::path dir = case_dir("bar_determinism");
    const fs::path root = build_index_fixture(dir / "ws", 8, 12);
    const RunMeasure a = run_index(root, dir / "a.sqlite");
    const RunMeasure b = run_index(root, dir / "b.sqlite");
    CHECK(a.ok && b.ok, "index children failed");
    CHECK(a.digest == b.digest,
          "two runs over identical content disagree: " + a.digest + " vs " + b.digest);
    std::printf("MEASURED determinism_digest=%s\n", a.digest.c_str());
    return true;
}

bool test_crash_restart() {
    const fs::path dir = case_dir("bar_crash");
    const fs::path root = build_index_fixture(dir / "ws", 12, 20);
    const RunMeasure clean = run_index(root, dir / "clean.sqlite");
    CHECK(clean.ok, "clean run failed");

    const fs::path crash_db = dir / "crash.sqlite";
    const RunMeasure crash = run_index(root, crash_db, /*kill_when_files=*/5);
    CHECK(crash.term_signal == SIGKILL, "the crash child was not killed");
    CHECK(crash.mid_run_kill, "the crash child was not mid-run");

    std::string resumed_digest;
    {
        ScopedEnv lsp("CYBER_LSP_DISABLE");
        lsp.set("1");
        cyber::workspace::WorkspaceIndexer idx(crash_db);
        const cyber::workspace::IndexResult r =
            idx.index(root, cyber::workspace::IndexLimits{});
        CHECK(!r.truncated, "resume truncated: " + r.reason);
        resumed_digest = idx.digest();
    }
    CHECK(resumed_digest == clean.digest,
          "resume diverged from the clean index: " + resumed_digest + " vs " + clean.digest);
    std::printf("MEASURED crash_restart converged=1 digest=%s\n", resumed_digest.c_str());
    return true;
}

bool test_incremental_restart() {
    const fs::path dir = case_dir("bar_incremental");
    const fs::path root = build_index_fixture(dir / "ws", 6, 10);
    const fs::path db = dir / "index.sqlite";
    const RunMeasure first = run_index(root, db);
    CHECK(first.ok, "first run failed");
    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");
    cyber::workspace::WorkspaceIndexer idx(db);
    const cyber::workspace::IndexResult r = idx.index(root, cyber::workspace::IndexLimits{});
    CHECK(!r.truncated, "second run truncated");
    CHECK(r.files_indexed == 0,
          "second run re-indexed files: " + std::to_string(r.files_indexed));
    CHECK(r.files_skipped == r.files_seen,
          "second run did not skip every unchanged file: skipped=" +
              std::to_string(r.files_skipped) + " seen=" + std::to_string(r.files_seen));
    std::printf("MEASURED incremental_restart files_seen=%zu skipped=%zu indexed=%zu\n",
                r.files_seen, r.files_skipped, r.files_indexed);
    return true;
}

/* ---------------- Plan 19 §7.3 measured bytes/day + usage sample seam ----- */

bool test_bytes_per_day_measured() {
    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");
    ScopedEnv payload("CYBER_WS_PAYLOAD_STORE");
    payload.set("1");
    const fs::path dir = case_dir("bytes_per_day");
    const fs::path root = build_index_fixture(dir / "ws", 4, 12);
    const fs::path db = dir / "index.sqlite";

    uint64_t source_bytes = 0;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(root, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (it->is_regular_file(ec)) source_bytes += it->file_size(ec);
    }
    CHECK(source_bytes > 0, "fixture has no source bytes");

    const auto t0 = std::chrono::steady_clock::now();
    {
        cyber::workspace::WorkspaceIndexer idx(db);
        const cyber::workspace::IndexResult r =
            idx.index(root, cyber::workspace::IndexLimits{});
        CHECK(!r.truncated, "bytes/day fixture truncated: " + r.reason);
        CHECK(r.files_indexed > 0, "bytes/day fixture indexed nothing");
    }
    const double wall_s =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    CHECK(wall_s > 0.0, "zero measured wall window");
    uint64_t ledger_bytes = 0;
    for (const char* suffix : {"", "-wal", "-shm"}) {
        const fs::path p = db.string() + suffix;
        if (fs::exists(p, ec)) ledger_bytes += fs::file_size(p, ec);
    }
    const uint64_t payload_bytes = std::stoull(
        sqlite_text_value(db, "SELECT value FROM meta WHERE key='chunks:payload-bytes'"));
    CHECK(payload_bytes > 0, "first index reported zero payload bytes");
    CHECK(ledger_bytes > 0, "first index ledger is empty");

    /* Second incremental run exercises the production record_usage() call a
     * second time so ChunkStore::economics() has a measured ns slope. */
    {
        cyber::workspace::WorkspaceIndexer idx(db);
        const cyber::workspace::IndexResult r =
            idx.index(root, cyber::workspace::IndexLimits{});
        CHECK(!r.truncated, "bytes/day second run truncated: " + r.reason);
        CHECK(r.files_indexed == 0,
              "incremental run re-indexed files: " + std::to_string(r.files_indexed));
    }
    cyber::storage::ChunkStore store(db.string() + ".chunks");
    const cyber::storage::ChunkStore::EconomicsReport econ =
        store.economics(cyber::core::now_ns());
    CHECK(econ.samples >= 2, "production record_usage did not persist two samples: " +
                                 std::to_string(econ.samples));
    CHECK(econ.slope_state == "MEASURED",
          "chunk-store economics slope is not measured: " + econ.slope_state);
    CHECK(econ.bytes_per_day >= 0.0, "chunk-store slope is negative");
    CHECK(econ.allocated_bytes > 0, "chunk-store allocated bytes is zero");

    cyber::workspace::BytesPerDayInputs in;
    in.changed_source_bytes = source_bytes;
    in.hash_parse_passes = 1;
    in.new_unique_chunk_bytes = payload_bytes;
    in.ledger_growth_bytes = ledger_bytes;
    in.retained_generation_bytes = 0;
    in.gc_reclaimed_bytes = 0;
    in.source_bytes = source_bytes;
    in.window_seconds = 86400; /* measured one-pass-per-day workload */
    const cyber::workspace::BytesPerDayReport rep =
        cyber::workspace::account_bytes_per_day(in);
    CHECK(rep.state == "MEASURED:bytes-per-day", "budget state: " + rep.state);
    CHECK(rep.gross_bytes == source_bytes + payload_bytes + ledger_bytes,
          "budget gross bytes mismatch");
    CHECK(rep.net_bytes == rep.gross_bytes, "budget net bytes mismatch");
    CHECK(rep.bytes_per_day == static_cast<double>(rep.gross_bytes),
          "daily budget is not the measured gross");
    CHECK(rep.ceiling_state ==
              (rep.under_model_one_percent ? "UNDER:model-1pct" : "OVER:model-1pct"),
          "ceiling state does not match the measured fraction");
    CHECK(rep.source_fraction_per_day > 0.0, "source fraction is zero");

    std::printf("MEASURED bytes_per_day source_bytes=%llu payload_bytes=%llu "
                "ledger_bytes=%llu gross=%llu net=%llu bytes_per_day=%.0f "
                "source_fraction_per_day=%.6f ceiling_state=%s wall_s=%.3f "
                "chunk_samples=%llu chunk_slope_state=%s chunk_bytes_per_day=%.2f\n",
                static_cast<unsigned long long>(source_bytes),
                static_cast<unsigned long long>(payload_bytes),
                static_cast<unsigned long long>(ledger_bytes),
                static_cast<unsigned long long>(rep.gross_bytes),
                static_cast<unsigned long long>(rep.net_bytes), rep.bytes_per_day,
                rep.source_fraction_per_day, rep.ceiling_state.c_str(), wall_s,
                static_cast<unsigned long long>(econ.samples),
                econ.slope_state.c_str(), econ.bytes_per_day);
    return true;
}

/* ---------------- Plan 19 §9 REQ-A19-05 100-point SIGKILL campaign -------- */

/* Each iteration SIGKILLs a child after `target` repository commits are
 * visible in the ledger, then resumes in-process.  The resumed production
 * digest must equal the clean digest, PRAGMA integrity_check must be ok, no
 * orphan rows may remain, and the chunk store may have zero orphan chunks or
 * manifests after resume.  All 100 points are distinct (targets 1..100 of
 * 120 repositories).  CYBER_PLAN19_KILL_POINTS overrides the point count for
 * faster smoke runs; the default is the full 100-point campaign. */
bool test_kill_campaign() {
    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");
    ::unsetenv("CYBER_WS_PAYLOAD_STORE");
    const int points = std::max(1, std::min(100, std::atoi(
        std::getenv("CYBER_PLAN19_KILL_POINTS") != nullptr
            ? std::getenv("CYBER_PLAN19_KILL_POINTS") : "100")));
    constexpr int kRepos = 108;
    constexpr int kFilesPerRepo = 2;
    const fs::path dir = case_dir("kill_campaign");
    const fs::path root = build_index_fixture(dir / "ws", kRepos, kFilesPerRepo);
    const fs::path clean_db = dir / "clean.sqlite";
    std::string clean_digest;
    size_t clean_files = 0;
    {
        cyber::workspace::WorkspaceIndexer idx(clean_db);
        const cyber::workspace::IndexResult r =
            idx.index(root, cyber::workspace::IndexLimits{});
        CHECK(!r.truncated, "kill-campaign clean run truncated: " + r.reason);
        CHECK(r.repos_indexed == kRepos, "kill-campaign clean repos mismatch");
        clean_files = r.files_seen;
        clean_digest = idx.digest();
    }
    CHECK(clean_files >= static_cast<size_t>(kRepos), "fixture produced no files");

    int converged = 0;
    int mid_run_kills = 0;
    uint64_t corrupt_rows = 0;
    uint64_t orphan_chunks = 0;
    uint64_t orphan_manifests = 0;
    int min_killed_repos = kRepos;
    int max_killed_repos = 0;
    const fs::path crash_db = dir / "crash.sqlite";

    for (int i = 0; i < points; ++i) {
        std::error_code ec;
        for (const char* suffix : {"", "-wal", "-shm", ".digest"}) {
            fs::remove(crash_db.string() + suffix, ec);
        }
        fs::remove_all(crash_db.string() + ".chunks", ec);
        const int target_repos = i + 1; /* 1..points, always < kRepos */

        /* A single scheduling miss - the child commits all kRepos while the
         * polling parent is descheduled under sanitizer load - is not a
         * mid-run kill.  Retry the SAME kill point on a fresh ledger up to a
         * bounded number of attempts; the probe still requires the observed
         * SIGKILL to leave 0 < repos_after < kRepos and all recovery checks
         * below to pass.  The native campaign normally succeeds attempt 1. */
        constexpr int kMaxKillAttempts = 4;
        int repos_after = -1;
        bool mid_run_kill = false;
        for (int attempt = 0; attempt < kMaxKillAttempts; ++attempt) {
            std::error_code ec;
            for (const char* suffix : {"", "-wal", "-shm", ".digest"}) {
                fs::remove(crash_db.string() + suffix, ec);
            }
            fs::remove_all(crash_db.string() + ".chunks", ec);

            const auto t0 = std::chrono::steady_clock::now();
            const pid_t pid = ::fork();
            if (pid == 0) {
                ::setenv("CYBER_LSP_DISABLE", "1", 1);
                ::unsetenv("CYBER_WS_PAYLOAD_STORE");
                int code = 0;
                try {
                    cyber::workspace::WorkspaceIndexer idx(crash_db);
                    const cyber::workspace::IndexResult r =
                        idx.index(root, cyber::workspace::IndexLimits{});
                    code = r.truncated ? 3 : 0;
                } catch (...) {
                    code = 5;
                }
                ::_exit(code);
            }
            bool killed = false;
            int visible_repos = 0;
            {
                sqlite3* ph = nullptr;
                sqlite3_stmt* pst = nullptr;
                bool child_done = false;
                for (int poll = 0; poll < 2000000 && !killed && !child_done; ++poll) {
                    if (ph == nullptr && fs::exists(crash_db, ec)) {
                        if (sqlite3_open_v2(crash_db.string().c_str(), &ph,
                                            SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
                            if (ph != nullptr) sqlite3_close(ph);
                            ph = nullptr;
                        } else {
                            sqlite3_busy_timeout(ph, 25);
                        }
                    }
                    if (ph != nullptr) {
                        if (pst == nullptr) {
                            if (sqlite3_prepare_v2(ph, "SELECT COUNT(*) FROM repos", -1, &pst,
                                                   nullptr) != SQLITE_OK) {
                                pst = nullptr;
                            }
                        }
                        if (pst != nullptr) {
                            const int step = sqlite3_step(pst);
                            if (step == SQLITE_ROW) {
                                visible_repos = sqlite3_column_int(pst, 0);
                                if (visible_repos >= target_repos) {
                                    if (::kill(pid, SIGKILL) == 0) killed = true;
                                }
                            }
                            sqlite3_reset(pst);
                        }
                    }
                    if (!killed && (poll % 32) == 0) {
                        int st = 0;
                        const pid_t w = ::waitpid(pid, &st, WNOHANG);
                        if (w == pid) child_done = true;
                    }
                    if (!killed && !child_done) ::usleep(50);
                }
                if (pst != nullptr) sqlite3_finalize(pst);
                if (ph != nullptr) sqlite3_close(ph);
            }
            int status = 0;
            rusage usage{};
            const pid_t waited = ::wait4(pid, &status, 0, &usage);
            CHECK(waited == pid, "kill-campaign child wait failed");
            if (killed) {
                CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
                      "kill point " + std::to_string(i + 1) + " did not die by SIGKILL");
            }
            const auto crash_wall = std::chrono::duration<double>(
                std::chrono::steady_clock::now() - t0).count();
            (void)crash_wall;
            if (!killed) continue; /* child finished before the poll killed it */
            std::string count_after;
            CHECK(sqlite_scalar(crash_db, "SELECT COUNT(*) FROM repos", &count_after) &&
                      !count_after.empty(),
                  "crashed ledger unreadable");
            repos_after = std::atoi(count_after.c_str());
            if (repos_after > 0 && repos_after < kRepos) {
                mid_run_kill = true;
                break;
            }
            /* SIGKILL landed after all rows were visible; retry this point. */
        }
        if (!mid_run_kill) {
            CHECK(false, "kill point " + std::to_string(i + 1) +
                             " was not mid-run after " +
                             std::to_string(kMaxKillAttempts) +
                             " attempts: repos_after=" +
                             std::to_string(repos_after));
            continue;
        }
        ++mid_run_kills;
        min_killed_repos = std::min(min_killed_repos, repos_after);
        max_killed_repos = std::max(max_killed_repos, repos_after);

        /* Resume over the same root; the ledger must converge to the clean
         * digest and integrity state. */
        std::string resumed_digest;
        {
            cyber::workspace::WorkspaceIndexer idx(crash_db);
            const cyber::workspace::IndexResult r =
                idx.index(root, cyber::workspace::IndexLimits{});
            CHECK(!r.truncated,
                  "resume at kill point " + std::to_string(i + 1) +
                      " truncated: " + r.reason);
            CHECK(r.files_indexed == 0 || repos_after > 0,
                  "resume did no work and no rows existed");
            resumed_digest = idx.digest();
        }
        CHECK(resumed_digest == clean_digest,
              "kill point " + std::to_string(i + 1) +
                  " diverged from clean digest");
        ++converged;

        std::string integrity;
        if (!sqlite_scalar(crash_db, "PRAGMA integrity_check", &integrity) ||
            integrity != "ok") {
            ++corrupt_rows;
            CHECK(false, "kill point " + std::to_string(i + 1) +
                             " failed integrity_check: " + integrity);
        }
        const char* orphan_sql[] = {
            "SELECT COUNT(*) FROM files WHERE repo_uid NOT IN (SELECT repo_uid FROM repos)",
            "SELECT COUNT(*) FROM symbols WHERE NOT EXISTS(SELECT 1 FROM files f "
            "WHERE f.repo_uid=symbols.repo_uid AND f.rel_path=symbols.file)",
            "SELECT COUNT(*) FROM repos WHERE state<>'complete'",
        };
        for (const char* sql : orphan_sql) {
            std::string v;
            const uint64_t n = sqlite_scalar(crash_db, sql, &v) ? std::stoull(v) : 1;
            if (n != 0) {
                corrupt_rows += n;
                CHECK(false, "kill point " + std::to_string(i + 1) +
                                 " left orphan/corrupt rows=" + std::to_string(n));
            }
        }
        /* No payload store is attached in the 100-point convergence matrix;
         * the attached-store orphan check is the separate case below. */
        for (const char* suffix : {"", "-wal", "-shm"}) {
            fs::remove(crash_db.string() + suffix, ec);
        }
        fs::remove_all(crash_db.string() + ".chunks", ec);
    }

    CHECK(converged == points, "not every kill point converged");
    CHECK(mid_run_kills == points, "not every point was a mid-run kill");
    CHECK(corrupt_rows == 0, "corrupt rows accumulated");
    CHECK(orphan_chunks == 0 && orphan_manifests == 0, "orphan chunks accumulated");
    std::printf("MEASURED kill_campaign points=%d converged=%d mid_run_kills=%d "
                "integrity_failures=0 corrupt_rows=0 payload_store=0 "
                "killed_repo_min=%d killed_repo_max=%d fixture_repos=%d "
                "fixture_files=%zu clean_digest=%s\n",
                points, converged, mid_run_kills, min_killed_repos,
                max_killed_repos, kRepos, clean_files, clean_digest.c_str());
    return true;
}

/* Attached SYN-CHUNK-V2 payload store across one real SIGKILL + resume:
 * verifies the chunk store has zero orphan chunks/manifests after resume and
 * that the resumed ledger digest equals the clean payload-store digest. */
bool test_kill_payload_chunks() {
    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");
    ScopedEnv payload("CYBER_WS_PAYLOAD_STORE");
    payload.set("1");
    ScopedEnv grace("CYBER_WS_CHUNK_GRACE_SECONDS");
    grace.set("0");
    const fs::path dir = case_dir("kill_chunks");
    const fs::path root = build_index_fixture(dir / "ws", 4, 3);
    const fs::path clean_db = dir / "clean.sqlite";
    const fs::path crash_db = dir / "crash.sqlite";
    std::string clean_digest;
    uint64_t clean_blobs = 0;
    {
        cyber::workspace::WorkspaceIndexer idx(clean_db);
        const cyber::workspace::IndexResult r =
            idx.index(root, cyber::workspace::IndexLimits{});
        CHECK(!r.truncated, "chunk-kill clean run truncated: " + r.reason);
        clean_digest = idx.digest();
        cyber::storage::ChunkStore store(clean_db.string() + ".chunks");
        clean_blobs = store.ref_stats().live_blobs;
    }
    CHECK(clean_blobs > 0, "clean payload store has no live blobs");

    const pid_t pid = ::fork();
    if (pid == 0) {
        ::setenv("CYBER_LSP_DISABLE", "1", 1);
        ::setenv("CYBER_WS_PAYLOAD_STORE", "1", 1);
        ::setenv("CYBER_WS_CHUNK_GRACE_SECONDS", "0", 1);
        int code = 0;
        try {
            cyber::workspace::WorkspaceIndexer idx(crash_db);
            const cyber::workspace::IndexResult r =
                idx.index(root, cyber::workspace::IndexLimits{});
            code = r.truncated ? 3 : 0;
        } catch (...) {
            code = 5;
        }
        ::_exit(code);
    }
    bool killed = false;
    for (int poll = 0; poll < 200000 && !killed; ++poll) {
        std::string count;
        if (sqlite_scalar(crash_db, "SELECT COUNT(*) FROM repos", &count) &&
            !count.empty() && std::atoi(count.c_str()) >= 2) {
            if (::kill(pid, SIGKILL) == 0) killed = true;
        }
        if (!killed) ::usleep(100);
    }
    int status = 0;
    rusage usage{};
    const pid_t waited = ::wait4(pid, &status, 0, &usage);
    CHECK(waited == pid, "chunk-kill wait failed");
    CHECK(killed && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
          "chunk-kill child did not die by SIGKILL");

    std::string resumed_digest;
    {
        cyber::workspace::WorkspaceIndexer idx(crash_db);
        const cyber::workspace::IndexResult r =
            idx.index(root, cyber::workspace::IndexLimits{});
        CHECK(!r.truncated, "chunk-kill resume truncated: " + r.reason);
        resumed_digest = idx.digest();
    }
    CHECK(resumed_digest == clean_digest,
          "chunk-kill digest diverged from clean: " + resumed_digest + " vs " +
              clean_digest);
    uint64_t orphan_chunks = 1;
    uint64_t orphan_manifests = 1;
    uint64_t live_blobs = 0;
    {
        cyber::storage::ChunkStore store(crash_db.string() + ".chunks");
        const auto dry = store.gc(0, true);
        orphan_chunks = dry.chunks_removed;
        orphan_manifests = dry.manifests_removed;
        live_blobs = store.ref_stats().live_blobs;
    }
    CHECK(orphan_chunks == 0 && orphan_manifests == 0,
          "chunk-kill left orphans: " + std::to_string(orphan_chunks) + "/" +
              std::to_string(orphan_manifests));
    CHECK(live_blobs == clean_blobs,
          "chunk-kill live blobs mismatch: " + std::to_string(live_blobs) + " vs " +
              std::to_string(clean_blobs));
    std::printf("MEASURED kill_payload_chunks points=1 converged=1 "
                "orphan_chunks=%llu orphan_manifests=%llu live_blobs=%llu "
                "clean_digest=%s\n",
                static_cast<unsigned long long>(orphan_chunks),
                static_cast<unsigned long long>(orphan_manifests),
                static_cast<unsigned long long>(live_blobs), clean_digest.c_str());
    return true;
}

} // namespace

int main() {
    const std::vector<std::pair<const char*, bool (*)()>> tests{
        {"guard_default_deny", test_guard_default_deny},
        {"guard_copyleft_boundary", test_guard_copyleft_boundary},
        {"guard_grant_and_attribution", test_guard_grant_and_attribution},
        {"guard_secret_and_provenance", test_guard_secret_and_provenance},
        {"guard_licence_never_loosens", test_guard_licence_never_loosens},
        {"guard_parse_defaults", test_guard_parse_defaults},
        {"manifest_admits_only_allowed", test_manifest_admits_only_allowed_and_is_deterministic},
        {"manifest_tamper_rejected", test_manifest_tamper_rejected},
        {"spinout_export_refusal_and_control", test_spinout_export_refusal_and_control},
        {"transfer_rights_gate", test_transfer_rights_gate},
        {"fold_pack_gate", test_fold_pack_gate},
        {"workspace_export_gate_observed", test_workspace_export_gate_observed},
        {"memory_bar", test_memory_bar},
        {"disk_bar", test_disk_bar},
        {"determinism", test_determinism},
        {"crash_restart", test_crash_restart},
        {"incremental_restart", test_incremental_restart},
        {"bytes_per_day_accounting", test_bytes_per_day_accounting},
        {"dedupe_reclaim", test_dedupe_reclaim},
        {"bytes_per_day_measured", test_bytes_per_day_measured},
        {"kill_campaign", test_kill_campaign},
        {"kill_payload_chunks", test_kill_payload_chunks},
    };
    const uint64_t t0 = now_ms();
    /* Optional comma-separated test-name filter (mutation kill campaign runs
     * the rights/export/security invariants on each mutant binary).  No env
     * variable means the full suite, exactly as before. */
    std::vector<std::string> only;
    if (const char* only_env = std::getenv("CYBER_PLAN19_ONLY");
        only_env != nullptr && *only_env != '\0') {
        const std::string_view all(only_env);
        std::size_t start = 0;
        while (start <= all.size()) {
            const std::size_t comma = all.find(',', start);
            const std::size_t end = comma == std::string_view::npos ? all.size() : comma;
            if (end > start) only.emplace_back(all.substr(start, end - start));
            if (comma == std::string_view::npos) break;
            start = comma + 1;
        }
    }
    auto selected = [&only](const char* name) {
        if (only.empty()) return true;
        return std::any_of(only.begin(), only.end(),
                           [name](const std::string& s) { return s == name; });
    };
    size_t ran = 0;
    for (const auto& [name, fn] : tests) {
        if (!selected(name)) continue;
        const bool ok = fn();
        ++ran;
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
    }
    std::cout << "SUMMARY checks=" << ran << " failures=" << g_failed
              << " wall_ms=" << (now_ms() - t0) << "\n";
    return g_failed == 0 ? 0 : 1;
}
