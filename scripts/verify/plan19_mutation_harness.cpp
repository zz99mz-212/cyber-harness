/*
 * plan19_mutation_harness.cpp - mutation-kill harness for Plan 19
 * rights/export/security invariants (export_rights_guard.hpp and
 * plan19_budget.hpp).  This is the fast, header-only subset of the real
 * assertions in tests/test_export_rights_guard.cpp, used by
 * scripts/verify/run_plan19_mutation_kill_campaign.py so 100 source mutants
 * can be compiled and executed without rebuilding the full integration suite.
 *
 * Build (private, no CMake/Make side effects):
 *   g++ -std=c++23 -O0 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -fPIC -Iinclude -c scripts/verify/plan19_mutation_harness.cpp \
 *       -o <private>/harness.o
 */

#include "cyber/export_rights_guard.hpp"
#include "cyber/plan19_budget.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;

#define HARNESS_CHECK(cond, msg)                                                       \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "FAIL %s:%d - %s\n", __func__, __LINE__, (msg));      \
            ++g_failures;                                                              \
        }                                                                              \
    } while (0)

using namespace cyber::export_rights;

ExportEvidence ok_evidence() {
    ExportEvidence e;
    e.repo_uid = "repo_control";
    e.material_id = "material_control";
    e.rights = MaterialRights::Permissive;
    e.licence = "MIT";
    e.operator_owned = true;
    e.attribution_present = true;
    e.content_sha256 = std::string(64, 'a');
    e.provenance_sha256 = std::string(64, 'b');
    return e;
}

void test_vocabulary_and_parse() {
    HARNESS_CHECK(std::string(material_rights_name(MaterialRights::OperatorOwned)) ==
                      "OperatorOwned", "name OperatorOwned");
    HARNESS_CHECK(std::string(material_rights_name(MaterialRights::OwnerAuthorized)) ==
                      "OwnerAuthorized", "name OwnerAuthorized");
    HARNESS_CHECK(std::string(material_rights_name(MaterialRights::Permissive)) ==
                      "Permissive", "name Permissive");
    HARNESS_CHECK(std::string(material_rights_name(MaterialRights::PublicDomain)) ==
                      "PublicDomain", "name PublicDomain");
    HARNESS_CHECK(std::string(material_rights_name(MaterialRights::CopyleftGpl)) ==
                      "CopyleftGpl", "name CopyleftGpl");
    HARNESS_CHECK(std::string(material_rights_name(MaterialRights::Proprietary)) ==
                      "Proprietary", "name Proprietary");
    HARNESS_CHECK(std::string(material_rights_name(MaterialRights::NoLicense)) ==
                      "NoLicense", "name NoLicense");
    HARNESS_CHECK(std::string(material_rights_name(MaterialRights::UnknownQuarantine)) ==
                      "UnknownQuarantine", "name UnknownQuarantine");
    HARNESS_CHECK(std::string(material_rights_name(static_cast<MaterialRights>(99))) ==
                      "UnknownQuarantine", "out-of-range name fallback");

    HARNESS_CHECK(std::string(export_purpose_name(ExportPurpose::Export)) == "Export",
                  "purpose Export");
    HARNESS_CHECK(std::string(export_purpose_name(ExportPurpose::Pack)) == "Pack",
                  "purpose Pack");
    HARNESS_CHECK(std::string(export_purpose_name(ExportPurpose::Train)) == "Train",
                  "purpose Train");
    HARNESS_CHECK(std::string(destination_rights_name(DestinationRights::Closed)) == "Closed",
                  "dest Closed");
    HARNESS_CHECK(std::string(destination_rights_name(DestinationRights::CopyleftGpl)) ==
                      "CopyleftGpl", "dest CopyleftGpl");

    HARNESS_CHECK(parse_material_rights("") == MaterialRights::UnknownQuarantine,
                  "empty parse");
    HARNESS_CHECK(parse_material_rights("unknown") == MaterialRights::UnknownQuarantine,
                  "unknown parse");
    HARNESS_CHECK(parse_material_rights("UnknownQuarantine") == MaterialRights::UnknownQuarantine,
                  "quarantine name parse");
    HARNESS_CHECK(parse_material_rights("QUARANTINE") == MaterialRights::UnknownQuarantine,
                  "QUARANTINE parse");
    HARNESS_CHECK(parse_material_rights("no-license") == MaterialRights::NoLicense,
                  "no-license parse");
    HARNESS_CHECK(parse_material_rights("NoLicense") == MaterialRights::NoLicense,
                  "NoLicense parse");
    HARNESS_CHECK(parse_material_rights("none") == MaterialRights::NoLicense, "none parse");
    HARNESS_CHECK(parse_material_rights("proprietary") == MaterialRights::Proprietary,
                  "proprietary parse");
    HARNESS_CHECK(parse_material_rights("commercial") == MaterialRights::Proprietary,
                  "commercial parse");
    HARNESS_CHECK(parse_material_rights("All-Rights-Reserved") == MaterialRights::Proprietary,
                  "allrightsreserved parse");
    HARNESS_CHECK(parse_material_rights("AGPL-3.0-only") == MaterialRights::CopyleftGpl,
                  "AGPL parse");
    HARNESS_CHECK(parse_material_rights("LGPL-2.1") == MaterialRights::CopyleftGpl,
                  "LGPL parse");
    HARNESS_CHECK(parse_material_rights("GPL-3.0-or-later") == MaterialRights::CopyleftGpl,
                  "GPL parse");
    HARNESS_CHECK(parse_material_rights("copyleft") == MaterialRights::CopyleftGpl,
                  "copyleft parse");
    HARNESS_CHECK(parse_material_rights("PublicDomain") == MaterialRights::PublicDomain,
                  "publicdomain parse");
    HARNESS_CHECK(parse_material_rights("CC0-1.0") == MaterialRights::PublicDomain,
                  "cc0 parse");
    HARNESS_CHECK(parse_material_rights("Unlicense") == MaterialRights::PublicDomain,
                  "unlicense parse");
    HARNESS_CHECK(parse_material_rights("Permissive") == MaterialRights::Permissive,
                  "Permissive parse");
    HARNESS_CHECK(parse_material_rights("MIT") == MaterialRights::Permissive, "MIT parse");
    HARNESS_CHECK(parse_material_rights("Apache-2.0") == MaterialRights::Permissive,
                  "Apache parse");
    HARNESS_CHECK(parse_material_rights("BSD-3-Clause") == MaterialRights::Permissive,
                  "BSD parse");
    HARNESS_CHECK(parse_material_rights("ISC") == MaterialRights::Permissive, "ISC parse");
    HARNESS_CHECK(parse_material_rights("OwnerAuthorized") == MaterialRights::OwnerAuthorized,
                  "OwnerAuthorized parse");
    HARNESS_CHECK(parse_material_rights("Owner-Authorized") == MaterialRights::OwnerAuthorized,
                  "Owner-Authorized parse");
    HARNESS_CHECK(parse_material_rights("OperatorOwned") == MaterialRights::OperatorOwned,
                  "OperatorOwned parse");
    HARNESS_CHECK(parse_material_rights("operator") == MaterialRights::OperatorOwned,
                  "operator parse");
    HARNESS_CHECK(parse_material_rights("something-new") == MaterialRights::UnknownQuarantine,
                  "unknown class parse");
}

void test_licence_obligation() {
    HARNESS_CHECK(licence_obligation("AGPL-3.0", MaterialRights::Permissive) ==
                      MaterialRights::CopyleftGpl, "AGPL label escalates");
    HARNESS_CHECK(licence_obligation("gpl-3.0", MaterialRights::Permissive) ==
                      MaterialRights::CopyleftGpl, "lowercase gpl label escalates");
    HARNESS_CHECK(licence_obligation("LGPL", MaterialRights::Permissive) ==
                      MaterialRights::CopyleftGpl, "LGPL label escalates");
    HARNESS_CHECK(licence_obligation("Copyleft", MaterialRights::Permissive) ==
                      MaterialRights::CopyleftGpl, "copyleft label escalates");
    HARNESS_CHECK(licence_obligation("proprietary", MaterialRights::Permissive) ==
                      MaterialRights::Proprietary, "proprietary label escalates");
    HARNESS_CHECK(licence_obligation("All Rights Reserved", MaterialRights::Permissive) ==
                      MaterialRights::Proprietary, "all rights reserved label escalates");
    HARNESS_CHECK(licence_obligation("commercial", MaterialRights::Permissive) ==
                      MaterialRights::Proprietary, "commercial label escalates");
    HARNESS_CHECK(licence_obligation("closed-source", MaterialRights::Permissive) ==
                      MaterialRights::Proprietary, "closed-source label escalates");
    HARNESS_CHECK(licence_obligation("closed source", MaterialRights::Permissive) ==
                      MaterialRights::Proprietary, "closed source label escalates");
    HARNESS_CHECK(licence_obligation("no-license", MaterialRights::Permissive) ==
                      MaterialRights::NoLicense, "no-license label escalates");
    HARNESS_CHECK(licence_obligation("No License", MaterialRights::Permissive) ==
                      MaterialRights::NoLicense, "No License label escalates");
    HARNESS_CHECK(licence_obligation("unlicensed", MaterialRights::Permissive) ==
                      MaterialRights::NoLicense, "unlicensed label escalates");
    HARNESS_CHECK(licence_obligation("unknown", MaterialRights::Permissive) ==
                      MaterialRights::UnknownQuarantine, "unknown label escalates");
    HARNESS_CHECK(licence_obligation("quarantine", MaterialRights::Permissive) ==
                      MaterialRights::UnknownQuarantine, "quarantine label escalates");
    /* A permissive label never downgrades the class. */
    HARNESS_CHECK(licence_obligation("MIT", MaterialRights::CopyleftGpl) ==
                      MaterialRights::CopyleftGpl, "MIT does not downgrade copyleft");
    HARNESS_CHECK(licence_obligation("Apache-2.0", MaterialRights::Proprietary) ==
                      MaterialRights::Proprietary, "Apache does not downgrade proprietary");
    HARNESS_CHECK(licence_obligation("", MaterialRights::OwnerAuthorized) ==
                      MaterialRights::OwnerAuthorized, "empty keeps class");
    HARNESS_CHECK(licence_obligation("GPL", MaterialRights::UnknownQuarantine) ==
                      MaterialRights::UnknownQuarantine, "quarantine stays strongest");
    HARNESS_CHECK(licence_obligation("proprietary", MaterialRights::CopyleftGpl) ==
                      MaterialRights::Proprietary, "proprietary over copyleft");
    HARNESS_CHECK(licence_obligation("no-license", MaterialRights::Proprietary) ==
                      MaterialRights::NoLicense, "no-license over proprietary");
}

void test_sha256_hex() {
    HARNESS_CHECK(is_sha256_hex(std::string(64, 'a')), "lower hex valid");
    HARNESS_CHECK(is_sha256_hex(std::string(64, 'A')), "upper hex valid");
    HARNESS_CHECK(is_sha256_hex(std::string(64, '0')), "digit hex valid");
    HARNESS_CHECK(is_sha256_hex("0123456789abcdefABCDEF01234567890123456789abcdefABCDEF0123456789"),
                  "mixed hex valid");
    HARNESS_CHECK(!is_sha256_hex(std::string(63, 'a')), "63 hex invalid");
    HARNESS_CHECK(!is_sha256_hex(std::string(65, 'a')), "65 hex invalid");
    HARNESS_CHECK(!is_sha256_hex(""), "empty hex invalid");
    HARNESS_CHECK(!is_sha256_hex(std::string(63, 'a') + "g"), "g invalid");
    HARNESS_CHECK(!is_sha256_hex(std::string(63, 'a') + "G"), "G invalid");
    HARNESS_CHECK(!is_sha256_hex(std::string(63, 'a') + "/"), "slash invalid");
    HARNESS_CHECK(!is_sha256_hex(std::string(63, 'a') + ":"), "colon invalid");
    HARNESS_CHECK(!is_sha256_hex(std::string(63, 'a') + "["), "@ invalid");
    HARNESS_CHECK(!is_sha256_hex(std::string(63, 'a') + "`"), "backtick invalid");
    HARNESS_CHECK(!is_sha256_hex(std::string(63, 'a') + "{"), "brace invalid");
}

void test_decision_matrix() {
    ExportEvidence quarantine = ok_evidence();
    quarantine.rights = MaterialRights::UnknownQuarantine;
    quarantine.licence = "";
    const ExportVerdict q = decide_export_rights(quarantine);
    HARNESS_CHECK(!q.allowed && q.nodata() &&
                      q.state == "NODATA:rights-unknown-quarantine",
                  "quarantine default deny state");
    HARNESS_CHECK(q.rights_class == "UnknownQuarantine", "quarantine rights_class");
    quarantine.export_eligible_claim = true;
    const ExportVerdict q_claim = decide_export_rights(quarantine);
    HARNESS_CHECK(!q_claim.allowed && q_claim.red() &&
                      q_claim.state == "RED:rights-unknown-quarantine",
                  "quarantine claimed RED");
    quarantine.export_eligible_claim = false;
    quarantine.licence = "MIT";
    const ExportVerdict q_mit = decide_export_rights(quarantine);
    HARNESS_CHECK(!q_mit.allowed && q_mit.nodata(), "MIT never upgrades quarantine");

    const ExportVerdict control = decide_export_rights(ok_evidence());
    HARNESS_CHECK(control.allowed && control.state == "ADMIT:Permissive",
                  "permissive control admitted");

    ExportEvidence prop = ok_evidence();
    prop.rights = MaterialRights::Proprietary;
    const ExportVerdict p = decide_export_rights(prop);
    HARNESS_CHECK(!p.allowed && p.nodata() && p.state == "NODATA:rights-proprietary",
                  "proprietary NODATA");
    prop.export_eligible_claim = true;
    const ExportVerdict p_red = decide_export_rights(prop);
    HARNESS_CHECK(!p_red.allowed && p_red.red() && p_red.state == "RED:rights-proprietary",
                  "proprietary claimed RED");

    ExportEvidence none = ok_evidence();
    none.rights = MaterialRights::NoLicense;
    none.licence = "";
    const ExportVerdict n = decide_export_rights(none);
    HARNESS_CHECK(!n.allowed && n.nodata() && n.state == "NODATA:no-rights-basis",
                  "no licence NODATA");
    none.export_eligible_claim = true;
    const ExportVerdict n_red = decide_export_rights(none);
    HARNESS_CHECK(!n_red.allowed && n_red.red() && n_red.state == "RED:no-rights-basis",
                  "no licence claimed RED");

    ExportEvidence agpl = ok_evidence();
    agpl.licence = "AGPL-3.0-only";
    const ExportVerdict a_closed = decide_export_rights(agpl);
    HARNESS_CHECK(!a_closed.allowed && a_closed.nodata() &&
                      a_closed.state == "NODATA:rights-copyleft-into-non-gpl-target",
                  "AGPL closed refused");
    HARNESS_CHECK(a_closed.rights_class == "CopyleftGpl", "AGPL rights_class");
    const ExportVerdict a_gpl =
        decide_export_rights(agpl, ExportPurpose::Export, DestinationRights::CopyleftGpl);
    HARNESS_CHECK(a_gpl.allowed && a_gpl.state == "ADMIT:CopyleftGpl:copyleft-target",
                  "AGPL into GPL admitted");
    agpl.export_eligible_claim = true;
    const ExportVerdict a_claim = decide_export_rights(agpl);
    HARNESS_CHECK(a_claim.red() && !a_claim.allowed, "AGPL claimed closed RED");

    ExportEvidence owner = ok_evidence();
    owner.rights = MaterialRights::OwnerAuthorized;
    owner.owner_grant = false;
    owner.attribution_present = false;
    const ExportVerdict o_grant = decide_export_rights(owner);
    HARNESS_CHECK(!o_grant.allowed && o_grant.state == "NODATA:grant-missing",
                  "owner export grant-missing");
    const ExportVerdict o_pack = decide_export_rights(owner, ExportPurpose::Pack);
    HARNESS_CHECK(o_pack.allowed && o_pack.state == "ADMIT:OwnerAuthorized",
                  "owner pack without grant admitted");
    const ExportVerdict o_train = decide_export_rights(owner, ExportPurpose::Train);
    HARNESS_CHECK(o_train.allowed, "owner train without grant admitted");
    owner.owner_grant = true;
    const ExportVerdict o_ok = decide_export_rights(owner);
    HARNESS_CHECK(o_ok.allowed && o_ok.state == "ADMIT:OwnerAuthorized",
                  "owner export with grant admitted");
    owner.owner_grant = true;
    owner.export_eligible_claim = true;
    const ExportVerdict o_ok_claim = decide_export_rights(owner);
    HARNESS_CHECK(o_ok_claim.allowed, "owner with grant unaffected by claim flag");

    ExportEvidence perm = ok_evidence();
    perm.attribution_present = false;
    const ExportVerdict r_attr = decide_export_rights(perm);
    HARNESS_CHECK(!r_attr.allowed && r_attr.state == "NODATA:attribution-missing",
                  "permissive attribution-missing");
    perm.export_eligible_claim = true;
    const ExportVerdict r_attr_red = decide_export_rights(perm);
    HARNESS_CHECK(r_attr_red.red() && r_attr_red.state == "RED:attribution-missing",
                  "permissive attribution claimed RED");
    const ExportVerdict r_pack = decide_export_rights(perm, ExportPurpose::Pack);
    HARNESS_CHECK(r_pack.allowed, "permissive pack without attribution admitted");
    const ExportVerdict r_train = decide_export_rights(perm, ExportPurpose::Train);
    HARNESS_CHECK(r_train.allowed, "permissive train without attribution admitted");
    perm.attribution_present = true;
    const ExportVerdict r_ok = decide_export_rights(perm);
    HARNESS_CHECK(r_ok.allowed && r_ok.state == "ADMIT:Permissive", "permissive admitted");

    ExportEvidence pd = ok_evidence();
    pd.rights = MaterialRights::PublicDomain;
    pd.licence = "CC0-1.0";
    const ExportVerdict pd_ok = decide_export_rights(pd);
    HARNESS_CHECK(pd_ok.allowed && pd_ok.state == "ADMIT:PublicDomain",
                  "public domain admitted");
    pd.licence = "AGPL";
    const ExportVerdict pd_agpl = decide_export_rights(pd);
    HARNESS_CHECK(!pd_agpl.allowed, "licence escalates public domain to copyleft");

    ExportEvidence op = ok_evidence();
    op.rights = MaterialRights::OperatorOwned;
    op.licence = "";
    const ExportVerdict op_ok = decide_export_rights(op);
    HARNESS_CHECK(op_ok.allowed && op_ok.state == "ADMIT:OperatorOwned",
                  "operator owned admitted");
    op.licence = "proprietary";
    const ExportVerdict op_prop = decide_export_rights(op);
    HARNESS_CHECK(!op_prop.allowed && op_prop.state == "NODATA:rights-proprietary",
                  "licence escalates operator owned");

    /* Every purpose refuses a closed copyleft/impossible class. */
    for (const ExportPurpose purpose :
         {ExportPurpose::Export, ExportPurpose::Pack, ExportPurpose::Train}) {
        const ExportVerdict v = decide_export_rights(quarantine, purpose);
        HARNESS_CHECK(!v.allowed, "quarantine refused for every purpose");
    }
}

void test_full_gate() {
    ExportEvidence secret = ok_evidence();
    secret.secret_findings = 3;
    const ExportVerdict s = decide_export(secret);
    HARNESS_CHECK(!s.allowed && s.red() && s.state == "RED:secret-material-present:3",
                  "secret findings RED with count");
    secret.secret_findings = 1;
    const ExportVerdict s1 = decide_export(secret);
    HARNESS_CHECK(!s1.allowed && s1.state == "RED:secret-material-present:1",
                  "secret findings count 1");
    secret.secret_findings = 0;

    ExportEvidence no_content = ok_evidence();
    no_content.content_sha256.clear();
    const ExportVerdict nc = decide_export(no_content);
    HARNESS_CHECK(!nc.allowed && nc.state == "NODATA:provenance-missing",
                  "missing content digest NODATA");
    ExportEvidence no_prov = ok_evidence();
    no_prov.provenance_sha256.clear();
    const ExportVerdict np = decide_export(no_prov);
    HARNESS_CHECK(!np.allowed && np.state == "NODATA:provenance-missing",
                  "missing provenance digest NODATA");
    ExportEvidence bad_content = ok_evidence();
    bad_content.content_sha256 = "zz";
    const ExportVerdict bc = decide_export(bad_content);
    HARNESS_CHECK(!bc.allowed && bc.red() && bc.state == "RED:content-sha-not-sha256",
                  "malformed content digest RED");
    ExportEvidence bad_prov = ok_evidence();
    bad_prov.provenance_sha256 = "zz";
    const ExportVerdict bp = decide_export(bad_prov);
    HARNESS_CHECK(!bp.allowed && bp.red() && bp.state == "RED:provenance-not-sha256",
                  "malformed provenance digest RED");
    ExportEvidence upper = ok_evidence();
    upper.content_sha256 = std::string(64, 'A');
    upper.provenance_sha256 = std::string(64, 'F');
    const ExportVerdict up = decide_export(upper);
    HARNESS_CHECK(up.allowed, "uppercase hex digests admitted");
    const ExportVerdict ok = decide_export(ok_evidence());
    HARNESS_CHECK(ok.allowed && ok.state == "ADMIT:Permissive",
                  "full gate control admitted");
    ExportEvidence denied = ok_evidence();
    denied.rights = MaterialRights::UnknownQuarantine;
    const ExportVerdict d = decide_export(denied);
    HARNESS_CHECK(!d.allowed && d.state == "NODATA:rights-unknown-quarantine",
                  "rights refusal short-circuits full gate");
}

void test_manifest_and_tamper() {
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

    ExportEvidence bad_sha = ok_evidence();
    bad_sha.material_id = "material_bad_sha";
    bad_sha.content_sha256 = "bad";
    rows.push_back(bad_sha);

    const ExportManifest m = assemble_export_manifest(rows, ExportPurpose::Export);
    HARNESS_CHECK(m.state == "RED:export-refused", "manifest RED state");
    HARNESS_CHECK(m.admitted == 1, "manifest admitted count");
    HARNESS_CHECK(m.refused_rights == 1, "manifest refused_rights count");
    HARNESS_CHECK(m.refused_secret == 1, "manifest refused_secret count");
    HARNESS_CHECK(m.refused_provenance == 2, "manifest refused_provenance count");
    HARNESS_CHECK(m.entries.size() == 1 &&
                      m.entries.front().material_id == "material_control",
                  "manifest admitted entry");
    HARNESS_CHECK(m.refusals.size() == 4, "manifest refusal rows");
    HARNESS_CHECK(m.refusals[0].material_id == "material_bad_sha" &&
                      m.refusals[1].material_id == "material_denied" &&
                      m.refusals[2].material_id == "material_no_prov" &&
                      m.refusals[3].material_id == "material_secret",
                  "manifest refusals sorted by material_id");
    HARNESS_CHECK(m.manifest_json.find("\"schema\":\"cyber.export_rights_manifest.v1\"") !=
                      std::string::npos, "manifest schema");
    HARNESS_CHECK(m.manifest_json.find("\"purpose\":\"Export\"") != std::string::npos,
                  "manifest purpose");
    HARNESS_CHECK(m.manifest_json.find("\"destination\":\"Closed\"") != std::string::npos,
                  "manifest destination");
    HARNESS_CHECK(m.manifest_json.find("control-content") == std::string::npos,
                  "manifest carries no payload text");
    HARNESS_CHECK(verify_export_manifest(m.manifest_json), "assembled manifest verifies");
    HARNESS_CHECK(m.manifest_sha256.size() == 64, "manifest sha length");

    /* Order independence. */
    std::vector<ExportEvidence> rev(rows.rbegin(), rows.rend());
    const ExportManifest m2 = assemble_export_manifest(rev, ExportPurpose::Export);
    HARNESS_CHECK(m2.manifest_sha256 == m.manifest_sha256,
                  "manifest sha order independent");
    HARNESS_CHECK(m2.manifest_json == m.manifest_json, "manifest json order independent");
    HARNESS_CHECK(m2.refusals.size() == m.refusals.size() &&
                      m2.refusals.front().material_id == m.refusals.front().material_id,
                  "manifest refusals sorted independent of input order");

    /* NODATA-only manifest. */
    std::vector<ExportEvidence> only_quarantine{denied};
    const ExportManifest nodata =
        assemble_export_manifest(only_quarantine, ExportPurpose::Pack);
    HARNESS_CHECK(nodata.state == "NODATA:no-admissible-material",
                  "NODATA-only manifest state");
    HARNESS_CHECK(nodata.admitted == 0 && nodata.refusals.size() == 1,
                  "NODATA-only manifest counts");
    HARNESS_CHECK(nodata.manifest_json.find("\"purpose\":\"Pack\"") != std::string::npos,
                  "NODATA manifest purpose Pack");
    const std::vector<ExportEvidence> pass_rows{ok_evidence()};
    const ExportManifest pass = assemble_export_manifest(pass_rows, ExportPurpose::Export);
    HARNESS_CHECK(pass.state == "PASS:export-manifest", "PASS manifest state");
    HARNESS_CHECK(pass.ok(), "manifest ok()");
    HARNESS_CHECK(!nodata.ok(), "NODATA manifest not ok()");

    /* Copyleft destination reflected in payload. */
    ExportEvidence agpl = ok_evidence();
    agpl.material_id = "material_agpl";
    agpl.licence = "AGPL-3.0";
    const std::vector<ExportEvidence> agpl_rows{agpl};
    const ExportManifest gpl_manifest = assemble_export_manifest(
        agpl_rows, ExportPurpose::Export, DestinationRights::CopyleftGpl);
    HARNESS_CHECK(gpl_manifest.state == "PASS:export-manifest",
                  "GPL destination manifest admits AGPL");
    HARNESS_CHECK(gpl_manifest.manifest_json.find("\"destination\":\"CopyleftGpl\"") !=
                      std::string::npos, "GPL destination in payload");
    const ExportManifest closed_manifest = assemble_export_manifest(
        agpl_rows, ExportPurpose::Export, DestinationRights::Closed);
    HARNESS_CHECK(closed_manifest.state == "RED:export-refused" ||
                      closed_manifest.state == "NODATA:no-admissible-material",
                  "closed destination refuses AGPL");

    /* JSON escaping: quotes, backslashes, newlines, tabs, control bytes. */
    ExportEvidence escaped = ok_evidence();
    escaped.material_id = std::string("id\"q\\b\n\r\t\x01\x1b" "end");
    escaped.repo_uid = "repo\\uid";
    escaped.licence = "lic\"ense";
    escaped.content_sha256 = std::string(64, '1');
    escaped.provenance_sha256 = std::string(64, '2');
    const std::vector<ExportEvidence> escaped_rows{escaped};
    const ExportManifest em = assemble_export_manifest(escaped_rows, ExportPurpose::Export);
    HARNESS_CHECK(verify_export_manifest(em.manifest_json), "escaped manifest verifies");
    HARNESS_CHECK(em.manifest_json.find("id\\\"q\\\\b\\n\\r\\t\\u0001\\u001bend") !=
                      std::string::npos, "manifest JSON escaped specials");
    HARNESS_CHECK(em.manifest_json.find("repo\\\\uid") != std::string::npos,
                  "manifest JSON escaped repo backslash");

    /* Tamper verification rejects each mutation. */
    const std::string& json = m.manifest_json;
    const std::size_t digest_at = json.find(m.entries.front().content_sha256);
    HARNESS_CHECK(digest_at != std::string::npos, "digest locatable");
    std::string flip_digest = json;
    flip_digest[digest_at] = flip_digest[digest_at] == '0' ? '1' : '0';
    HARNESS_CHECK(!verify_export_manifest(flip_digest), "digest flip rejected");
    std::string flip_state = json;
    const std::size_t state_at = flip_state.find("\"ADMIT:");
    HARNESS_CHECK(state_at != std::string::npos, "state locatable");
    flip_state[state_at + 1] = 'X';
    HARNESS_CHECK(!verify_export_manifest(flip_state), "state flip rejected");
    HARNESS_CHECK(!verify_export_manifest(json.substr(0, json.size() - 1)),
                  "truncated brace rejected");
    HARNESS_CHECK(!verify_export_manifest(json.substr(0, json.size() - 5)),
                  "truncated tail rejected");
    HARNESS_CHECK(!verify_export_manifest(json + " "), "trailing space rejected");
    HARNESS_CHECK(!verify_export_manifest(json + "x"), "trailing byte rejected");
    std::string bad_prefix = json;
    bad_prefix[1] = 'X';
    HARNESS_CHECK(!verify_export_manifest(bad_prefix), "bad schema prefix rejected");
    std::string bad_sha_char = json;
    const std::size_t sha_at = json.rfind("\"manifest_sha256\":\"");
    HARNESS_CHECK(sha_at != std::string::npos, "manifest sha marker locatable");
    bad_sha_char[sha_at + 19] = 'g';
    HARNESS_CHECK(!verify_export_manifest(bad_sha_char), "bad sha hex char rejected");
    HARNESS_CHECK(!verify_export_manifest(""), "empty manifest rejected");
    HARNESS_CHECK(!verify_export_manifest("{}"), "tiny manifest rejected");
    /* Same length after marker but declared sha size wrong (reject via length check). */
    HARNESS_CHECK(!verify_export_manifest(
                      std::string("{\"schema\":\"cyber.export_rights_manifest.v1\","
                                  "\"manifest_sha256\":\"") +
                      std::string(64, '0') + "\"}"),
                  "wrong-length manifest rejected");
}

void test_budget() {
    using namespace cyber::workspace;
    HARNESS_CHECK(sat_add_u64(1, 2) == 3, "sat_add normal");
    HARNESS_CHECK(sat_add_u64(UINT64_MAX, 1) == UINT64_MAX, "sat_add overflow");
    HARNESS_CHECK(sat_add_u64(UINT64_MAX - 1, 1) == UINT64_MAX, "sat_add boundary");
    HARNESS_CHECK(sat_add_u64(UINT64_MAX, UINT64_MAX) == UINT64_MAX, "sat_add both max");
    HARNESS_CHECK(sat_mul_u64(0, UINT64_MAX) == 0, "sat_mul zero");
    HARNESS_CHECK(sat_mul_u64(3, 4) == 12, "sat_mul normal");
    HARNESS_CHECK(sat_mul_u64(UINT64_MAX, 2) == UINT64_MAX, "sat_mul overflow");
    HARNESS_CHECK(sat_mul_u64(2, UINT64_MAX) == UINT64_MAX, "sat_mul overflow swapped");
    HARNESS_CHECK(sat_mul_u64(UINT64_MAX / 2, 2) == UINT64_MAX - 1, "sat_mul boundary");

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
    HARNESS_CHECK(r.gross_bytes == 2800, "budget gross");
    HARNESS_CHECK(r.net_bytes == 2500, "budget net");
    HARNESS_CHECK(r.state == "MEASURED:bytes-per-day", "budget state");
    HARNESS_CHECK(r.ceiling_state == "UNDER:model-1pct", "budget under ceiling");
    HARNESS_CHECK(r.under_model_one_percent, "budget under bool");
    HARNESS_CHECK(r.bytes_per_day > 2499.0 && r.bytes_per_day < 2501.0,
                  "budget daily rate");
    HARNESS_CHECK(r.source_fraction_per_day > 0.002499 &&
                      r.source_fraction_per_day < 0.002501, "budget fraction");

    in.window_seconds = 100;
    const BytesPerDayReport rate = account_bytes_per_day(in);
    HARNESS_CHECK(rate.bytes_per_day > 2'159'999.0 && rate.bytes_per_day < 2'160'001.0,
                  "budget continuous rate");
    HARNESS_CHECK(rate.ceiling_state == "OVER:model-1pct", "budget over ceiling");
    HARNESS_CHECK(!rate.under_model_one_percent, "budget over bool");

    in.window_seconds = 0;
    const BytesPerDayReport no_window = account_bytes_per_day(in);
    HARNESS_CHECK(no_window.state == "NODATA:window-missing", "zero window state");
    HARNESS_CHECK(no_window.ceiling_state == "NODATA:window-missing",
                  "zero window ceiling");
    HARNESS_CHECK(!no_window.under_model_one_percent, "zero window not under");

    in.window_seconds = 86400;
    in.source_bytes = 0;
    const BytesPerDayReport no_source = account_bytes_per_day(in);
    HARNESS_CHECK(no_source.state == "MEASURED:bytes-per-day", "source zero still measured");
    HARNESS_CHECK(no_source.ceiling_state == "NODATA:source-bytes-missing",
                  "source zero ceiling NODATA");
    HARNESS_CHECK(!no_source.under_model_one_percent, "source zero not under");

    in.source_bytes = 1'000'000;
    in.gc_reclaimed_bytes = 999999;
    const BytesPerDayReport clamped = account_bytes_per_day(in);
    HARNESS_CHECK(clamped.net_bytes == 0, "gc reclaim clamps net to zero");
    HARNESS_CHECK(clamped.bytes_per_day == 0.0, "clamped rate zero");
    in.gc_reclaimed_bytes = 2800;
    const BytesPerDayReport exact = account_bytes_per_day(in);
    HARNESS_CHECK(exact.net_bytes == 0, "gc reclaim exact gross yields zero");
    in.gc_reclaimed_bytes = 0;

    /* Exactly at the 1% ceiling is UNDER (<=). */
    in.changed_source_bytes = 10000;
    in.hash_parse_passes = 1;
    in.new_unique_chunk_bytes = 0;
    in.ledger_growth_bytes = 0;
    in.retained_generation_bytes = 0;
    in.gc_reclaimed_bytes = 0;
    in.source_bytes = 1'000'000;
    in.window_seconds = 86400;
    const BytesPerDayReport boundary = account_bytes_per_day(in);
    HARNESS_CHECK(boundary.bytes_per_day == 10000.0, "boundary rate");
    HARNESS_CHECK(boundary.under_model_one_percent &&
                      boundary.ceiling_state == "UNDER:model-1pct",
                  "exact 1% is under");
    in.changed_source_bytes = 10001;
    const BytesPerDayReport above = account_bytes_per_day(in);
    HARNESS_CHECK(!above.under_model_one_percent &&
                      above.ceiling_state == "OVER:model-1pct",
                  "above 1% is over");
}

} // namespace

int main() {
    test_vocabulary_and_parse();
    test_licence_obligation();
    test_sha256_hex();
    test_decision_matrix();
    test_full_gate();
    test_manifest_and_tamper();
    test_budget();
    if (g_failures != 0) {
        std::fprintf(stderr, "HARNESS_FAIL failures=%d\n", g_failures);
        return 1;
    }
    std::printf("HARNESS_PASS\n");
    return 0;
}
