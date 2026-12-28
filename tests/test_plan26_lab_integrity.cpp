#include "cyber/lab_gap_record.hpp"
#include "cyber/self_index_parity.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/workspace.hpp"
#include "cyber/workspace_index.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "harness_root.hpp"
#include "scratch_root.hpp"

namespace fs = std::filesystem;
using cyber::arch::LabGapDisposition;
using cyber::arch::LabGapLedgerValidation;
using cyber::arch::LabGapRecord;
using cyber::arch::PlanMap;
using cyber::arch::admit_lab_gap_record;
using cyber::arch::to_string;
using cyber::arch::validate_lab_gap_ledger;
using cyber::arch::GapSeverity;

namespace {

int g_checks = 0;
int g_failed = 0;

void check(bool cond, const std::string& msg) {
    ++g_checks;
    if (!cond) {
        ++g_failed;
        std::printf("FAIL %s\n", msg.c_str());
    } else {
        std::printf("ok   %s\n", msg.c_str());
    }
}

const std::string kShaA(64, 'a');
const std::string kShaB(64, 'b');
const std::string kShaC(64, 'c');
const std::string kPlan26 = "26-SELF-HOSTING-FRONTIER-LABORATORY.md";

LabGapRecord make_record(const std::string& id, const std::string& plane = "L3",
                         const std::string& plan = kPlan26) {
    LabGapRecord r;
    r.id = id;
    r.master_plane = plane;
    r.owning_plan = plan;
    r.description = "gap " + id;
    r.evidence_sha256 = kShaA;
    r.severity = GapSeverity::High;
    r.disposition = LabGapDisposition::Planned;
    r.observed_ns = 1700000000000000000ull;
    return r;
}

bool load_real_plans(PlanMap& out) {
    std::string err;
    const fs::path dir = fs::path(test_support::harness_root()) / "plans" / "plans";
    return PlanMap::load(dir, out, err);
}

void write_text(const fs::path& p, std::string_view text) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

/* ------------------------------------------------------------ plan map */

void test_plan_map() {
    std::printf("--- plan map ---\n");
    PlanMap plans;
    std::string err;
    const fs::path dir = fs::path(test_support::harness_root()) / "plans" / "plans";
    check(PlanMap::load(dir, plans, err), "plans/plans/*.md loads: " + err);
    check(plans.size() >= 26, "plan map contains the numbered plan set");
    check(plans.contains(kPlan26), "plan map contains the exact Plan 26 filename");
    check(!plans.contains("26"), "numeric alias is not an exact plan filename");
    check(plans.sha256().size() == 64, "plan map carries a SHA-256");
    const std::string json = plans.to_json();
    check(json.find("\"schema\":\"plan-map-v1\"") != std::string::npos,
          "plan map JSON names its schema");
    check(json.find(kPlan26) != std::string::npos, "plan map JSON lists the plan files");

    PlanMap again;
    check(PlanMap::load(dir, again, err) && again.to_json() == json,
          "plan map JSON is deterministic");
    check(plans.sha256() == again.sha256(), "plan map hash is deterministic");

    PlanMap missing;
    check(!PlanMap::load(dir / "does-not-exist", missing, err),
          "missing plan directory is refused");
    check(err.rfind("NODATA:plan-map-unreadable:", 0) == 0,
          "missing plan directory has a typed NODATA reason");
}

/* ------------------------------------------------------------ admission */

void test_admission_matrix(const PlanMap& plans) {
    std::printf("--- admission matrix ---\n");
    check(admit_lab_gap_record(make_record("g1"), plans).admitted,
          "complete planned record admitted");

    struct Case {
        const char* what;
        LabGapRecord record;
        std::string reason;
    };
    std::vector<Case> cases;
    {
        LabGapRecord r = make_record("g1", "", kPlan26);
        cases.push_back({"missing master_plane", r, "RED:CW_A26_ORPHAN_PROPOSAL:master_plane"});
    }
    {
        LabGapRecord r = make_record("g1", "L11", kPlan26);
        cases.push_back({"plane L11", r, "RED:CW_A26_TWELFTH_PLANE:L11"});
    }
    {
        LabGapRecord r = make_record("g1", "L03", kPlan26);
        cases.push_back({"plane L03 non-canonical", r, "RED:CW_A26_TWELFTH_PLANE:L03"});
    }
    {
        LabGapRecord r = make_record("g1", "Layer Nine", kPlan26);
        cases.push_back({"plane prose", r, "RED:CW_A26_TWELFTH_PLANE:Layer Nine"});
    }
    {
        LabGapRecord r = make_record("g1", "L3", "");
        cases.push_back({"missing owning_plan", r, "RED:CW_A26_ORPHAN_PROPOSAL:owning_plan"});
    }
    {
        LabGapRecord r = make_record("g1", "L3", "../" + kPlan26);
        cases.push_back({"path-like owning_plan", r,
                         "RED:CW_A26_ORPHAN_PROPOSAL:owning_plan:../" + kPlan26});
    }
    {
        LabGapRecord r = make_record("g1", "L3", "99-NOT-IN-MAP.md");
        cases.push_back({"unknown plan", r,
                         "RED:CW_A26_ORPHAN_PROPOSAL:unknown-plan:99-NOT-IN-MAP.md"});
    }
    {
        LabGapRecord r = make_record("g1");
        r.id.clear();
        cases.push_back({"missing id", r, "NODATA:missing-id"});
    }
    {
        LabGapRecord r = make_record("g1");
        r.evidence_sha256 = "not-a-sha";
        cases.push_back({"malformed evidence SHA", r, "NODATA:evidence-sha-invalid"});
    }
    {
        LabGapRecord r = make_record("g1");
        r.disposition = LabGapDisposition::Quarantined;
        cases.push_back({"quarantine without reopen", r,
                         "NODATA:CW_A26_GAP_LOST:no-reopen-condition"});
    }
    {
        LabGapRecord r = make_record("g1");
        r.disposition = LabGapDisposition::Quarantined;
        r.reopen_condition = "reopen after a while";
        cases.push_back({"quarantine with undated reopen", r,
                         "NODATA:CW_A26_GAP_LOST:reopen-not-dated"});
    }
    {
        LabGapRecord r = make_record("g1");
        r.disposition = LabGapDisposition::Retired;
        cases.push_back({"retired without reason", r,
                         "NODATA:CW_A26_GAP_LOST:retired-without-reason"});
    }
    {
        LabGapRecord r = make_record("g1");
        r.disposition = LabGapDisposition::Retired;
        r.retire_reason = "superseded by plan 45";
        r.retire_receipt_sha256 = "short";
        cases.push_back({"retired without receipt", r,
                         "NODATA:CW_A26_GAP_LOST:retired-without-receipt"});
    }
    {
        LabGapRecord r = make_record("g1");
        r.disposition = LabGapDisposition::None;
        r.nodata_source = true;
        cases.push_back({"NODATA row with no disposition", r,
                         "NODATA:CW_A26_GAP_LOST:no-disposition"});
    }
    {
        LabGapRecord r = make_record("g1");
        r.disposition = LabGapDisposition::None;
        r.unsealed_source = true;
        cases.push_back({"unsealed row with no disposition", r,
                         "NODATA:CW_A26_GAP_LOST:no-disposition"});
    }
    {
        LabGapRecord r = make_record("g1");
        r.reopen = true;
        cases.push_back({"reopen without target", r,
                         "NODATA:CW_A26_GAP_LOST:reopen-without-target"});
    }
    {
        LabGapRecord r = make_record("g1");
        r.supersedes = "g0";
        cases.push_back({"supersedes without reopen", r,
                         "NODATA:CW_A26_GAP_LOST:supersedes-without-reopen"});
    }

    for (const Case& c : cases) {
        const auto adm = admit_lab_gap_record(c.record, plans);
        check(!adm.admitted, std::string(c.what) + ": rejected");
        check(adm.reason == c.reason,
              std::string(c.what) + ": typed reason (" + adm.reason + ")");
    }

    LabGapRecord q = make_record("q1");
    q.disposition = LabGapDisposition::Quarantined;
    q.reopen_condition = "reopen 2027-01-01 or when a receipt exists";
    check(admit_lab_gap_record(q, plans).admitted, "dated quarantine admitted");

    LabGapRecord ret = make_record("r1");
    ret.disposition = LabGapDisposition::Retired;
    ret.retire_reason = "superseded by plan 45";
    ret.retire_receipt_sha256 = kShaB;
    check(admit_lab_gap_record(ret, plans).admitted, "retired with reason + receipt admitted");

    LabGapRecord empty_ev = make_record("e1");
    empty_ev.evidence_sha256.clear();
    check(admit_lab_gap_record(empty_ev, plans).admitted,
          "absent evidence is admitted as typed absence");
    check(empty_ev.evidence_state() == "NODATA:no-receipt", "absent evidence stays NODATA");

    LabGapRecord ev = make_record("e2");
    check(ev.evidence_state() == "OK:" + kShaA, "present evidence is OK:<sha>");

    LabGapRecord reopen = make_record("q1#reopen");
    reopen.reopen = true;
    reopen.supersedes = "q1";
    check(admit_lab_gap_record(reopen, plans).admitted, "reopen with target admitted");

    // Without a plan map, the token shape is still enforced (but membership is not).
    check(admit_lab_gap_record(make_record("g1", "L3", "99-NOT-IN-MAP.md")).admitted,
          "structural admission accepts a valid filename when no map is consulted");

    check(cyber::arch::lab_gap_has_iso_date("2027-01-01"), "ISO date detected");
    check(!cyber::arch::lab_gap_has_iso_date("2027-13-01"), "invalid month rejected");
    check(!cyber::arch::lab_gap_has_iso_date("eventually"), "undated text rejected");
}

/* ------------------------------------------------ total ledger validator */

void test_total_ledger(const PlanMap& plans) {
    std::printf("--- total ledger validator ---\n");
    std::vector<LabGapRecord> rows;
    rows.push_back(make_record("good-1"));
    rows.push_back(make_record("good-2", "L5"));
    {
        LabGapRecord q = make_record("good-q");
        q.disposition = LabGapDisposition::Quarantined;
        q.reopen_condition = "2027-06-30";
        rows.push_back(q);
    }
    {
        LabGapRecord r = make_record("good-ret");
        r.disposition = LabGapDisposition::Retired;
        r.retire_reason = "closed";
        r.retire_receipt_sha256 = kShaC;
        rows.push_back(r);
    }

    const LabGapLedgerValidation good = validate_lab_gap_ledger(rows, plans);
    check(good.total(), "all-good ledger accounts for every source row");
    check(good.ok(), "all-good ledger is ok");
    check(good.admitted_rows == rows.size() && good.rejected_rows == 0,
          "all-good ledger admits every row");
    check(good.orphans == 0 && good.missing_disposition_rows == 0,
          "all-good ledger has no orphans or lost dispositions");
    check(good.receipt_sha256().size() == 64, "ledger carries a receipt SHA");

    // Mixed ledger: every rejected row is refused by name, none dropped.
    std::vector<LabGapRecord> mixed = rows;
    mixed.push_back(make_record("bad-plane-missing", "", kPlan26));
    mixed.push_back(make_record("bad-plane", "L11", kPlan26));
    mixed.push_back(make_record("bad-plan", "L3", "99-NOT-IN-MAP.md"));
    {
        LabGapRecord r = make_record("bad-q");
        r.disposition = LabGapDisposition::Quarantined;
        r.reopen_condition = "eventually";
        mixed.push_back(r);
    }
    {
        LabGapRecord r = make_record("bad-nodata");
        r.disposition = LabGapDisposition::None;
        r.nodata_source = true;
        mixed.push_back(r);
    }
    {
        LabGapRecord r = make_record("bad-unsealed");
        r.disposition = LabGapDisposition::None;
        r.unsealed_source = true;
        mixed.push_back(r);
    }

    const LabGapLedgerValidation v = validate_lab_gap_ledger(mixed, plans);
    check(v.source_rows == mixed.size(), "validator counts every source row");
    check(v.admitted_rows + v.rejected_rows == v.source_rows,
          "admitted + rejected equals source rows");
    check(v.total(), "mixed ledger is total (nothing dropped)");
    check(!v.ok(), "mixed ledger is not ok");
    check(v.refusals.size() == v.rejected_rows, "one refusal per rejected row");
    check(v.admitted_rows == rows.size(), "all good rows admitted in mixed ledger");
    check(v.orphans == 3, "missing/wrong plane, twelfth plane and unknown plan are orphans");
    check(v.missing_disposition_rows == 2,
          "two NODATA/unsealed rows with no disposition are counted");

    std::map<std::size_t, std::string> refusal_at;
    for (const auto& ref : v.refusals) refusal_at[ref.index] = ref.reason;
    for (std::size_t i = 0; i < mixed.size(); ++i) {
        const auto adm = admit_lab_gap_record(mixed[i], plans);
        if (adm.admitted) {
            check(refusal_at.find(i) == refusal_at.end(),
                  "admitted row " + mixed[i].id + " has no refusal");
        } else {
            check(refusal_at.contains(i) && refusal_at[i] == adm.reason,
                  "refused row " + mixed[i].id + " keeps its typed reason");
        }
    }
    check(v.to_json().find("\"total\":true") != std::string::npos,
          "validation JSON records totality");
    check(v.to_json().find("\"ok\":false") != std::string::npos,
          "validation JSON records !ok on refusal");

    // Duplicate id is refused, not silently merged.
    std::vector<LabGapRecord> dup = {make_record("d1"), make_record("d1")};
    const LabGapLedgerValidation dv = validate_lab_gap_ledger(dup, plans);
    check(dv.total() && dv.admitted_rows == 1 && dv.rejected_rows == 1,
          "duplicate id is accounted for");
    check(dv.refusals.size() == 1 &&
              dv.refusals[0].reason == "NODATA:CW_A26_GAP_LOST:duplicate-id:d1",
          "duplicate id refusal is typed");
}

/* ------------------------------------------------------ determinism/tamper */

void test_json_and_tamper(const PlanMap& plans) {
    std::printf("--- deterministic JSON and tamper ---\n");
    const LabGapRecord r = make_record("g1");
    const std::string json = r.to_json();
    check(json == r.to_json(), "record JSON is byte-deterministic");
    check(r.record_sha256().size() == 64, "record SHA is 64 hex");
    check(json.find(r.record_sha256()) != std::string::npos,
          "record JSON carries its record SHA");

    LabGapRecord parsed;
    std::string perr;
    check(LabGapRecord::from_json(json, parsed, perr), "record JSON parses: " + perr);
    check(parsed == r, "record round-trips");
    check(parsed.to_json() == json, "re-serialization is byte-identical");

    std::string tampered = json;
    const std::size_t at = tampered.find("gap g1");
    if (at != std::string::npos) tampered.replace(at, 6, "gap X1");
    check(!LabGapRecord::from_json(tampered, parsed, perr),
          "tampered record body is rejected");
    check(perr == "lab-gap:record-sha-mismatch", "tamper reason is typed");

    std::string unknown = json;
    const std::size_t close = unknown.rfind('}');
    if (close != std::string::npos) unknown.insert(close, ",\"extra\":\"x\"");
    check(!LabGapRecord::from_json(unknown, parsed, perr), "unknown key is rejected");
    check(perr == "lab-gap:unknown-key:extra", "unknown key reason is typed");

    std::string missing = json;
    const std::size_t idpos = missing.find("\"id\":\"g1\",");
    if (idpos != std::string::npos) missing.erase(idpos, 10);
    check(!LabGapRecord::from_json(missing, parsed, perr), "missing key is rejected");
    check(perr.rfind("lab-gap:missing-key:", 0) == 0, "missing key reason is typed");

    std::vector<LabGapRecord> rows = {make_record("g1"), make_record("g2")};
    const LabGapLedgerValidation v1 = validate_lab_gap_ledger(rows, plans);
    const LabGapLedgerValidation v2 = validate_lab_gap_ledger(rows, plans);
    check(v1.to_json() == v2.to_json(), "validation JSON is byte-deterministic");
    check(v1.receipt_sha256() == v2.receipt_sha256(), "validation receipt is deterministic");
    const auto parsed_v = cyber::json::parse(v1.to_json());
    check(parsed_v.ok, "validation JSON parses");
    std::string embedded;
    check(parsed_v.ok && cyber::json::read_string(parsed_v.value, "receipt_sha256", &embedded),
          "validation JSON embeds receipt_sha256");
    check(embedded == v1.receipt_sha256(), "embedded receipt equals recomputed receipt");

    // Tamper: one field changed => different record SHA and ledger receipt.
    rows[0].description = "tampered description";
    const LabGapLedgerValidation changed = validate_lab_gap_ledger(rows, plans);
    check(changed.admitted[0].record_sha256() != v1.admitted[0].record_sha256(),
          "changed record has a different record SHA");
    check(changed.receipt_sha256() != v1.receipt_sha256(),
          "changed ledger has a different receipt SHA");

    LabGapLedgerValidation mutated = v1;
    mutated.admitted[0].evidence_sha256 = kShaB;
    check(mutated.receipt_sha256() != v1.receipt_sha256(),
          "in-memory mutation changes the receipt SHA");
}

/* ------------------------------------------------------- self-index parity */

void test_self_index_parity() {
    std::printf("--- self-index parity ---\n");
    test_support::ScratchRoot scratch;
    const fs::path repo = scratch / "fixture_repo";
    write_text(repo / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");
    write_text(repo / "include" / "a.hpp", "#pragma once\nint a();\nint b();\n");
    write_text(repo / "src" / "a.cpp", "#include \"a.hpp\"\nint a() { return 1; }\nint b() { return 2; }\n");

    const fs::path inc_db = scratch / "inc.db";
    {
        cyber::workspace::WorkspaceIndexer idx(inc_db);
        const auto r = idx.index(repo, cyber::workspace::IndexLimits{});
        check(!r.truncated, "baseline fixture index completes");
    }
    // Incremental mutation on the live ledger.
    write_text(repo / "src" / "a.cpp", "#include \"a.hpp\"\nint a() { return 11; }\nint b() { return 2; }\n");
    write_text(repo / "src" / "c.cpp", "int c() { return 3; }\n");

    const auto parity = cyber::workspace::check_self_index_parity(repo, scratch.path(), inc_db);
    check(parity.checked, "self-index parity checked");
    check(parity.equal, "incremental ledger equals fresh full rebuild");
    check(parity.incremental_sha256.size() == 64 &&
              parity.incremental_sha256 == parity.full_sha256,
          "incremental and full canonical hashes are equal 64-hex");
    check(parity.canonical_sha256 == parity.incremental_sha256,
          "canonical hash is the equal digest");
    check(parity.state == "OK:self-index-parity", "parity state is OK");
    check(!parity.rejected && parity.nodata_reason.empty(), "parity is not rejected/NODATA");
    check(parity.provenance.rights_basis == "owner-authorized",
          "provenance records rights basis owner-authorized");
    check(parity.provenance.privacy == "PRIVATE", "provenance records privacy PRIVATE");
    check(parity.provenance.is_private, "provenance marks the repo private");
    check(!parity.provenance.export_eligible, "provenance defaults export to denied");
    check(parity.provenance.measured_rights_class == "UnknownQuarantine",
          "no-licence fixture measures default-deny rights class");
    const std::string json = parity.to_json();
    check(json.find("\"rights_basis\":\"owner-authorized\"") != std::string::npos,
          "JSON carries the rights basis");
    check(json.find("\"privacy\":\"PRIVATE\"") != std::string::npos,
          "JSON carries the private provenance");
    check(json.find("\"private\":true") != std::string::npos,
          "JSON carries the private boolean");
    check(parity.receipt_sha256().size() == 64, "parity result carries a receipt SHA");
    check(parity.to_json() == json, "parity JSON is byte-deterministic");
    check(json.find(parity.receipt_sha256()) != std::string::npos,
          "parity JSON embeds its receipt SHA");

    const auto again = cyber::workspace::check_self_index_parity(repo, scratch.path(), inc_db);
    check(again.checked && again.equal, "repeated parity check stays equal");
    check(again.to_json() == json, "repeated parity check is byte-deterministic");

    auto tampered = parity;
    tampered.incremental_sha256 = std::string(64, '0');
    check(tampered.receipt_sha256() != parity.receipt_sha256(),
          "tampered parity result changes receipt SHA");

    const auto missing =
        cyber::workspace::check_self_index_parity(scratch / "absent_repo", scratch.path());
    check(!missing.checked && !missing.equal, "missing repo is never parity");
    check(missing.state == "NODATA:indexing-unavailable:repo-missing",
          "missing repo is typed NODATA");
    check(missing.nodata_reason == missing.state, "NODATA reason is mirrored");
    check(missing.to_json().find("\"checked\":false") != std::string::npos,
          "NODATA result reports checked=false");
}

/* ------------------------------------------------ special-case cut-wire */

void test_special_case_scan() {
    std::printf("--- self-root special-case scan ---\n");
    using cyber::workspace::scan_self_root_special_cases;
    check(scan_self_root_special_cases("int f(){ if (root == self) return 1; }").size() == 1,
          "root == self branch is caught");
    check(scan_self_root_special_cases("if (self == root) continue;").size() == 1,
          "self == root branch is caught");
    check(scan_self_root_special_cases("if (path == self.path) skip();").size() == 1,
          "path == self.path branch is caught");
    check(scan_self_root_special_cases("bool is_self = root == repo_root;").size() == 1,
          "is_self flag is caught");
    check(scan_self_root_special_cases("if (root == harness_root) return;").size() == 1,
          "root == harness_root branch is caught");
    check(scan_self_root_special_cases("if (path == root) return true;").empty(),
          "ordinary path containment is clean");
    check(scan_self_root_special_cases("if (repo.root == other.root) merge();").empty(),
          "ordinary root equality is clean");
    check(scan_self_root_special_cases("// if (root == self) return;\nint x;").empty(),
          "comment mention is ignored");
    check(scan_self_root_special_cases("const char* s = \"if (root == self)\";").empty(),
          "string literal mention is ignored");
    check(scan_self_root_special_cases("int x = 0;\nif (a != b) { x++; }\n").empty(),
          "ordinary comparison is clean");

    const auto lines = scan_self_root_special_cases("int a;\n\nif (root == self) {\n  return 1;\n}\n", "x.cpp");
    check(lines.size() == 1 && lines[0].line == 3 && lines[0].file == "x.cpp",
          "hit records exact file and line number");
    check(lines.size() == 1 && lines[0].text.find("root == self") != std::string::npos,
          "hit records the source line text");

    test_support::ScratchRoot scratch;
    const fs::path injected = scratch / "injected_indexer.cpp";
    write_text(injected, "int scan() {\n  if (root == self) return 0;\n  return 1;\n}\n");

    cyber::workspace::SelfIndexParityOptions opts;
    opts.scratch_root = scratch / "probe";
    opts.extra_source_files = {injected};
    const auto rejected = cyber::workspace::run_self_index_parity(opts);
    check(rejected.special_case_found, "injected root==self special case is detected");
    check(rejected.rejected, "injected special case rejects the self-index");
    check(rejected.state == "RED:CW_A26_SELF_INDEX_SPECIAL_CASE",
          "special case returns CW_A26_SELF_INDEX_SPECIAL_CASE");
    check(rejected.special_case_hits.size() == 1 && rejected.special_case_hits[0].line == 2,
          "special-case rejection points at the injected branch");
    check(rejected.to_json().find("\"special_case_found\":true") != std::string::npos,
          "JSON records the special-case finding");
    check(rejected.receipt_sha256().size() == 64,
          "special-case rejection still carries a receipt SHA");

    // Full harness over a scratch fixture plus the real source tree.
    cyber::workspace::SelfIndexParityOptions full;
    full.scratch_root = scratch / "full_probe";
    full.source_root = test_support::harness_root();
    const auto full_result = cyber::workspace::run_self_index_parity(full);
    check(!full_result.special_case_found && !full_result.rejected,
          "shipped indexing sources have no self-root special case");
    check(full_result.checked && full_result.equal,
          "scratch self-index fixture incremental == full rebuild");
    check(full_result.state == "OK:self-index-parity",
          "full self-index probe state is OK");
    check(full_result.provenance.rights_basis == "owner-authorized" &&
              full_result.provenance.privacy == "PRIVATE" &&
              full_result.provenance.is_private,
          "full self-index probe carries private/owner-authorized provenance");
    check(full_result.receipt_sha256().size() == 64, "full probe receipt SHA present");

    cyber::workspace::SelfIndexParityOptions no_rights;
    no_rights.rights_basis.clear();
    const auto no_rights_result = cyber::workspace::run_self_index_parity(no_rights);
    check(no_rights_result.state == "NODATA:no-rights-basis" &&
              no_rights_result.nodata_reason == "NODATA:no-rights-basis",
          "absent rights basis is typed NODATA (default deny)");
}

} // namespace

int main() {
    PlanMap plans;
    if (!load_real_plans(plans)) {
        std::printf("FAIL cannot load plans/plans/*.md\n");
        return 1;
    }
    test_plan_map();
    test_admission_matrix(plans);
    test_total_ledger(plans);
    test_json_and_tamper(plans);
    test_self_index_parity();
    test_special_case_scan();

    if (g_failed != 0) {
        std::printf("%d/%d checks failed\n", g_failed, g_checks);
        return 1;
    }
    std::printf("all %d checks passed\n", g_checks);
    return 0;
}
