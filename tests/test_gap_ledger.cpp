#include "cyber/gap_ledger.hpp"

#include "cyber/macro_graph.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#include "scratch_root.hpp"

using namespace cyber::arch;

namespace {

namespace fs = std::filesystem;

test_support::ScratchRoot g_scratch;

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

GapRecord make_record(const std::string& id, const std::string& plane = "L3",
                      const std::string& plan = "26") {
    GapRecord r;
    r.id = id;
    r.master_plane = plane;
    r.owning_plan = plan;
    r.description = "gap " + id;
    r.severity = GapSeverity::High;
    r.received_ns = 1700000000000000000ull;
    return r;
}

std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void write_file(const fs::path& p, std::string_view text) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t nl = text.find('\n', pos);
        lines.push_back(text.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos));
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return lines;
}

std::string join_lines(const std::vector<std::string>& lines) {
    std::string out;
    for (const std::string& l : lines) {
        out += l;
        out.push_back('\n');
    }
    return out;
}

/* ---------------------------------------------------------------- admission */

void test_vocabulary() {
    std::printf("--- vocabulary ---\n");
    check(std::string(to_string(GapSeverity::Critical)) == "critical", "severity name");
    check(std::string(to_string(GapDisposition::Quarantined)) == "quarantined",
          "disposition name");
    GapSeverity sev = GapSeverity::Low;
    check(parse_gap_severity("high", sev) && sev == GapSeverity::High, "severity parse");
    check(!parse_gap_severity("urgent", sev), "unknown severity rejected");
    GapDisposition disp = GapDisposition::Planned;
    check(parse_gap_disposition("retired", disp) && disp == GapDisposition::Retired,
          "disposition parse");
    check(!parse_gap_disposition("maybe", disp), "unknown disposition rejected");
}

void test_admission() {
    std::printf("--- admission ---\n");
    check(admit_gap_record(make_record("g1")).admitted, "complete record admitted");

    GapAdmission a = admit_gap_record(make_record("g1", "", "26"));
    check(!a.admitted && a.reason == "CW_A26_ORPHAN_PROPOSAL:master_plane",
          "missing master_plane is CW_A26_ORPHAN_PROPOSAL");

    a = admit_gap_record(make_record("g1", "L11", "26"));
    check(!a.admitted && a.reason == "CW_A26_TWELFTH_PLANE:L11",
          "plane outside L0..L10 is CW_A26_TWELFTH_PLANE");

    a = admit_gap_record(make_record("g1", "Layer Nine", "26"));
    check(!a.admitted && a.reason == "CW_A26_TWELFTH_PLANE:Layer Nine",
          "non-plane vocabulary is CW_A26_TWELFTH_PLANE");

    a = admit_gap_record(make_record("g1", "L03", "26"));
    check(!a.admitted && a.reason == "CW_A26_TWELFTH_PLANE:L03",
          "non-canonical plane spelling is rejected");

    a = admit_gap_record(make_record("g1", "L3", ""));
    check(!a.admitted && a.reason == "CW_A26_ORPHAN_PROPOSAL:owning_plan",
          "missing owning_plan is CW_A26_ORPHAN_PROPOSAL");

    a = admit_gap_record(make_record("g1", "L3", "a/b"));
    check(!a.admitted && a.reason == "CW_A26_ORPHAN_PROPOSAL:owning_plan:a/b",
          "path-like owning_plan is refused by name");

    GapRecord r = make_record("g1");
    r.id.clear();
    a = admit_gap_record(r);
    check(!a.admitted && a.reason == "NODATA:missing-id", "empty id is typed NODATA");

    r = make_record("g1");
    r.evidence_sha256 = "xyz";
    a = admit_gap_record(r);
    check(!a.admitted && a.reason == "NODATA:evidence-sha-invalid",
          "malformed evidence SHA is typed NODATA");

    r = make_record("g1");
    r.evidence_sha256 = kShaA;
    check(admit_gap_record(r).admitted, "well-formed evidence SHA admitted");

    r = make_record("g1");
    r.disposition = GapDisposition::Quarantined;
    a = admit_gap_record(r);
    check(!a.admitted && a.reason == "CW_A26_GAP_LOST:no-reopen-condition",
          "quarantine without a reopen condition is CW_A26_GAP_LOST");

    r.reopen_condition = "2027-01-01 or when the receipt exists";
    check(admit_gap_record(r).admitted, "quarantine with a reopen condition admitted");

    r = make_record("g1");
    r.disposition = GapDisposition::Retired;
    a = admit_gap_record(r);
    check(!a.admitted && a.reason == "CW_A26_GAP_LOST:retired-without-reason",
          "retire without a reason is CW_A26_GAP_LOST");

    r.retire_reason = "superseded by plan 45";
    a = admit_gap_record(r);
    check(!a.admitted && a.reason == "CW_A26_GAP_LOST:retired-without-receipt",
          "retire without a graveyard receipt is CW_A26_GAP_LOST");

    r.retire_receipt_sha256 = kShaB;
    check(admit_gap_record(r).admitted, "retire with reason + receipt admitted");

    r = make_record("g1");
    r.reopen = true;
    a = admit_gap_record(r);
    check(!a.admitted && a.reason == "NODATA:reopen-without-target",
          "reopen without a target is typed NODATA");

    r.supersedes = "g0";
    check(admit_gap_record(r).admitted, "reopen with a target admitted");

    r = make_record("g1");
    r.supersedes = "g0";
    a = admit_gap_record(r);
    check(!a.admitted && a.reason == "NODATA:supersedes-without-reopen",
          "supersedes without reopen is typed NODATA");
}

/* ------------------------------------------------------------ chain/append */

void test_append_and_chain() {
    std::printf("--- append and hash chain ---\n");
    GapLedger ledger;
    check(!ledger.is_open(), "a ledger without a file is in-memory only");
    check(ledger.size() == 0 && ledger.next_seq() == 1, "empty ledger starts at seq 1");
    check(ledger.head_sha256() == std::string(kGapGenesisPrev), "empty head is the genesis");

    GapRecord stored1;
    GapRecord stored2;
    std::string err;
    check(ledger.append(make_record("g1"), &stored1, err), "first append admitted");
    check(stored1.seq == 1 && stored1.prev_sha256 == std::string(kGapGenesisPrev),
          "first row chains from genesis");
    check(stored1.record_sha256.size() == 64, "row is sealed with a SHA-256");
    check(ledger.append(make_record("g2", "L5", "07"), &stored2, err), "second append admitted");
    check(stored2.seq == 2 && stored2.prev_sha256 == stored1.record_sha256,
          "second row chains from the first");
    check(ledger.head_sha256() == stored2.record_sha256, "head is the newest row");
    check(ledger.verify_chain(err), "chain verifies");

    check(!ledger.append(make_record("g1"), nullptr, err), "duplicate id rejected");
    check(err == "NODATA:gap-ledger-duplicate-id:g1", "duplicate id reason is typed");
    check(ledger.size() == 2, "a rejected append does not mutate the ledger");

    // seq/prev/seal are ledger-assigned, never caller-trusted.
    GapRecord forged = make_record("g3");
    forged.seq = 99;
    forged.prev_sha256 = kShaA;
    forged.record_sha256 = kShaB;
    GapRecord stored3;
    check(ledger.append(std::move(forged), &stored3, err), "pre-sealed row admitted");
    check(stored3.seq == 3 && stored3.prev_sha256 == stored2.record_sha256 &&
              stored3.record_sha256 != kShaB,
          "caller-supplied seq/prev/seal are overwritten");

    // Exact plan register.
    GapLedger registered;
    registered.set_known_plans({"26", "45"});
    check(registered.append(make_record("p1", "L3", "26"), nullptr, err),
          "registered plan admitted");
    check(!registered.append(make_record("p2", "L3", "99"), nullptr, err),
          "unregistered plan rejected");
    check(err == "CW_A26_ORPHAN_PROPOSAL:owning_plan:99",
          "unregistered plan reason is CW_A26_ORPHAN_PROPOSAL");
}

void test_reopen() {
    std::printf("--- reopen disposition ---\n");
    GapLedger ledger;
    std::string err;

    GapRecord q = make_record("q1");
    q.disposition = GapDisposition::Quarantined;
    q.reopen_condition = "2027-01-01";
    check(ledger.append(std::move(q), nullptr, err), "quarantined row appended");

    GapRecord reopen_row;
    check(ledger.reopen_gap("q1", 42, "rechecked", &reopen_row, err), "quarantined gap reopened");
    check(reopen_row.reopen && reopen_row.supersedes == "q1", "reopen row names its target");
    check(reopen_row.id == "q1#reopen:2", "reopen id is deterministic from the seq");
    check(reopen_row.disposition == GapDisposition::Planned, "reopen row is planned again");
    check(reopen_row.master_plane == "L3" && reopen_row.owning_plan == "26",
          "reopen row inherits the descent keys");
    check(ledger.reopened("q1"), "target is marked reopened");
    check(ledger.find("q1")->disposition == GapDisposition::Quarantined,
          "the original row is never rewritten");
    check(ledger.find(reopen_row.id) != nullptr, "the reopen row is addressable");

    check(!ledger.reopen_gap("q1", 43, "", nullptr, err), "double reopen rejected");
    check(err == "NODATA:reopen-already:q1", "double reopen reason is typed");

    check(!ledger.reopen_gap("nope", 44, "", nullptr, err), "unknown reopen rejected");
    check(err == "NODATA:reopen-unknown:nope", "unknown reopen reason is typed");

    check(ledger.append(make_record("p1"), nullptr, err), "planned row appended");
    check(!ledger.reopen_gap("p1", 45, "", nullptr, err), "planned gap cannot be reopened");
    check(err == "NODATA:reopen-not-quarantined:p1", "planned reopen reason is typed");

    // A reopen row appended directly must obey the same rules.
    GapRecord direct = make_record("d1");
    direct.reopen = true;
    direct.supersedes = "nope";
    check(!ledger.append(std::move(direct), nullptr, err), "direct reopen of unknown id rejected");
    check(err == "NODATA:reopen-unknown:nope", "direct reopen reason is typed");
}

/* ------------------------------------------------------------ persistence */

void test_persistence_and_determinism() {
    std::printf("--- persistence ---\n");
    const fs::path dir = g_scratch / "persist";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path path_a = dir / "a.jsonl";
    const fs::path path_b = dir / "b.jsonl";

    std::vector<GapRecord> rows;
    GapRecord q = make_record("q1", "L5", "07");
    q.disposition = GapDisposition::Quarantined;
    q.reopen_condition = "2027-01-01";
    q.evidence_sha256 = kShaA;
    rows.push_back(make_record("g1"));
    rows.push_back(std::move(q));
    rows.push_back(make_record("g2", "L0", "master"));

    std::vector<GapRecord> sealed;
    for (const fs::path& path : {path_a, path_b}) {
        GapLedger ledger;
        std::string err;
        check(ledger.open(path.string(), err), "ledger opens on " + path.string());
        for (const GapRecord& r : rows) {
            GapRecord s;
            check(ledger.append(r, &s, err), "row appended to " + path.string());
            if (path == path_a) sealed.push_back(s);
        }
        ledger.close();
    }
    check(read_file(path_a) == read_file(path_b),
          "identical inputs serialize byte-identically");
    check(split_lines(read_file(path_a)).size() == rows.size(), "one JSONL line per row");

    GapLedger loaded;
    std::string err;
    check(loaded.open(path_a.string(), err), "written ledger replays");
    check(loaded.size() == rows.size(), "every row is replayed");
    check(loaded.verify_chain(err), "replayed chain verifies");
    for (std::size_t i = 0; i < sealed.size(); ++i) {
        check(loaded.records()[i] == sealed[i], "row " + std::to_string(i) + " round-trips");
    }

    // Appending after replay continues the chain, not a fresh one.
    GapRecord next;
    check(loaded.append(make_record("g3"), &next, err), "append after replay admitted");
    check(next.seq == rows.size() + 1, "append after replay continues the seq");
    check(next.prev_sha256 == loaded.records()[rows.size() - 1].record_sha256,
          "append after replay continues the chain");
    loaded.close();

    // A second open of the same file sees the appended row too.
    GapLedger again;
    check(again.open(path_a.string(), err), "second replay opens");
    check(again.size() == rows.size() + 1, "second replay sees every row");
    again.close();

    // Opening another file must never discard a non-empty ledger.
    GapLedger memory;
    check(memory.append(make_record("m1"), nullptr, err), "in-memory row appended");
    check(!memory.open((dir / "other.jsonl").string(), err),
          "open over a non-empty in-memory ledger is refused");
    check(err == "NODATA:ledger-nonempty", "non-empty refusal is typed");

    // A double open without close is refused, not silently nested.
    GapLedger twice;
    check(twice.open((dir / "twice.jsonl").string(), err), "ledger opens once");
    check(!twice.open((dir / "twice.jsonl").string(), err), "double open is refused");
    check(err == "NODATA:ledger-already-open", "double open reason is typed");
    twice.close();

    // Reopen persists as an ordinary row.
    GapLedger reopens;
    check(reopens.open((dir / "reopen.jsonl").string(), err), "reopen ledger opens");
    GapRecord q2 = make_record("q2");
    q2.disposition = GapDisposition::Quarantined;
    q2.reopen_condition = "receipt";
    check(reopens.append(std::move(q2), nullptr, err), "quarantine appended");
    check(reopens.reopen_gap("q2", 7, "", nullptr, err), "reopen appended");
    const std::string reopen_path = reopens.path();
    reopens.close();
    GapLedger replayed;
    check(replayed.open(reopen_path, err), "reopen ledger replays");
    check(replayed.reopened("q2"), "replayed reopen is visible");
    check(replayed.summary().reopened == 1, "summary counts the reopen row");
}

void test_tamper_and_replay() {
    std::printf("--- tamper and replay ---\n");
    const fs::path dir = g_scratch / "tamper";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path path = dir / "ledger.jsonl";

    {
        GapLedger ledger;
        std::string err;
        check(ledger.open(path.string(), err), "tamper fixture opens");
        check(ledger.append(make_record("g1"), nullptr, err), "row 1");
        check(ledger.append(make_record("g2"), nullptr, err), "row 2");
        check(ledger.append(make_record("g3"), nullptr, err), "row 3");
        ledger.close();
    }
    const std::vector<std::string> good = split_lines(read_file(path));
    check(good.size() == 3, "fixture has three lines");

    const auto expect_open_failure = [&](const std::vector<std::string>& lines,
                                        const std::string& prefix, const std::string& what) {
        write_file(path, join_lines(lines));
        GapLedger ledger;
        std::string err;
        const bool ok = ledger.open(path.string(), err);
        check(!ok, what + ": open fails");
        check(err.rfind(prefix, 0) == 0, what + ": typed reason (" + err + ")");
    };

    // Value tamper: the chain hash no longer matches.
    {
        std::vector<std::string> lines = good;
        const std::size_t at = lines[1].find("gap g2");
        check(at != std::string::npos, "tamper target found");
        lines[1].replace(at, 6, "gap X2");
        expect_open_failure(lines, "NODATA:gap-ledger-tamper:2", "field tamper");
    }
    // Replay: a duplicated line breaks the sequence.
    {
        std::vector<std::string> lines = good;
        std::vector<std::string> replayed;
        replayed.reserve(lines.size() + 1);
        for (std::size_t i = 0; i < lines.size(); ++i) {
            if (i == 2) replayed.push_back(lines[1]);
            replayed.push_back(lines[i]);
        }
        expect_open_failure(replayed, "NODATA:gap-ledger-replay:3", "duplicate line");
    }
    // Reorder: seq 3 appears where seq 2 is expected.
    {
        std::vector<std::string> lines = good;
        std::swap(lines[1], lines[2]);
        expect_open_failure(lines, "NODATA:gap-ledger-replay:2", "reordered lines");
    }
    // Truncation: the JSON no longer parses.
    {
        std::vector<std::string> lines = good;
        lines[2].resize(lines[2].size() / 2);
        expect_open_failure(lines, "NODATA:gap-ledger-malformed:3", "truncated line");
    }
    // Unknown field injection with the original hash: rejected as malformed
    // before any hash comparison can pass it.
    {
        std::vector<std::string> lines = good;
        const std::size_t at = lines[0].rfind('}');
        lines[0].insert(at, ",\"extra\":\"x\"");
        expect_open_failure(lines, "NODATA:gap-ledger-malformed:1", "unknown key");
    }
    // A deleted line leaves a sequence hole.
    {
        std::vector<std::string> lines = good;
        lines.erase(lines.begin() + 1);
        expect_open_failure(lines, "NODATA:gap-ledger-replay:2", "deleted line");
    }
}

/* ------------------------------------------------------------ queries */

void test_queries_and_summary() {
    std::printf("--- queries and summary ---\n");
    GapLedger ledger;
    std::string err;
    GapRecord r1 = make_record("g1", "L3", "26");
    r1.evidence_sha256 = kShaA;
    GapRecord r2 = make_record("g2", "L3", "26");
    GapRecord r3 = make_record("g3", "L5", "07");
    r3.disposition = GapDisposition::Quarantined;
    r3.reopen_condition = "2027-01-01";
    GapRecord r4 = make_record("g4", "L0", "master");
    for (GapRecord* r : {&r1, &r2, &r3, &r4}) {
        check(ledger.append(*r, nullptr, err), "query fixture row " + r->id);
    }
    check(ledger.by_plane("L3").size() == 2, "by_plane selects the plane");
    check(ledger.by_plane("L9").empty(), "by_plane is exact");
    check(ledger.by_plan("26").size() == 2, "by_plan selects the plan");
    check(ledger.by_plan("07").size() == 1, "by_plan is exact");

    const GapLedgerSummary s = ledger.summary();
    check(s.records == 4 && s.gaps == 4, "summary counts rows and gaps");
    check(s.planned == 3 && s.quarantined == 1 && s.retired == 0,
          "summary counts the latest disposition");
    check(s.reopened == 0, "summary has no reopen before one happens");
    check(s.no_receipt == 3, "summary counts rows exposing NODATA:no-receipt");
    check(s.by_plane.at("L3") == 2 && s.by_plan.at("26") == 2, "summary groups by plane/plan");
    const std::string text = s.to_text();
    check(text.find("records=4") != std::string::npos, "summary text is deterministic");
    check(text.find("plane L3 2") != std::string::npos, "summary text lists planes");

    // A reopen moves the gap's latest disposition without erasing the old row.
    check(ledger.reopen_gap("g3", 9, "", nullptr, err), "quarantined gap reopens");
    const GapLedgerSummary s2 = ledger.summary();
    check(s2.records == 5 && s2.gaps == 4, "reopen adds a row, not a gap");
    check(s2.quarantined == 0 && s2.planned == 4, "summary follows the reopen chain");
    check(s2.reopened == 1, "summary counts the reopen");

    GapRecord r = make_record("g5");
    r.evidence_sha256 = kShaB;
    check(r.evidence_state() == "OK:" + kShaB, "evidence state names a present SHA");
    r.evidence_sha256.clear();
    check(r.evidence_state() == "NODATA:no-receipt", "absent evidence is NODATA:no-receipt");
    r.evidence_sha256 = "short";
    check(r.evidence_state() == "NODATA:evidence-sha-invalid",
          "malformed evidence is typed NODATA");
}

/* ------------------------------------------------------------ JSON */

void test_json_roundtrip() {
    std::printf("--- JSON round-trip ---\n");
    GapLedger ledger;
    std::string err;
    GapRecord stored;
    check(ledger.append(make_record("g1"), &stored, err), "sealed row for round-trip");

    const std::string json = stored.to_json();
    GapRecord parsed;
    std::string perr;
    check(GapRecord::from_json(json, parsed, perr), "canonical row parses");
    check(parsed == stored, "canonical row round-trips");
    check(parsed.to_json() == json, "re-serialization is byte-identical");

    check(!GapRecord::from_json("", parsed, perr), "empty row rejected");
    check(!GapRecord::from_json("{\"id\":\"g1\"}", parsed, perr), "missing keys rejected");
    check(perr.rfind("gap-ledger:missing-key:", 0) == 0, "missing key reason is typed");

    std::string unknown = json;
    const std::size_t at = unknown.rfind('}');
    unknown.insert(at, ",\"extra\":\"x\"");
    check(!GapRecord::from_json(unknown, parsed, perr), "unknown key rejected");
    check(perr == "gap-ledger:unknown-key:extra", "unknown key reason is typed");

    std::string bad_bool = json;
    const std::size_t b = bad_bool.find("\"reopen\":false");
    if (b != std::string::npos) bad_bool.replace(b, 14, "\"reopen\":\"no\"");
    check(!GapRecord::from_json(bad_bool, parsed, perr), "wrong field kind rejected");
}

/* ------------------------------------------------------------ MAG harvest */

void test_mag_harvest() {
    std::printf("--- MAG harvest ---\n");
    MacroArchGraph g;
    Node req;
    req.id = "req:26:REQ-A26-04";
    req.name = "REQ-A26-04";
    req.kind = NodeKind::Requirement;
    req.master_plane = "L3";
    req.owning_plan = "26";
    req.evidence = EvidenceState::NoData;
    req.evidence_reason = "NODATA:no-receipt";
    check(g.add_node(req), "harvest: requirement added");

    Node cap;
    cap.id = "cap:eye-grid";
    cap.name = "eye-grid";
    cap.kind = NodeKind::Capability;
    cap.master_plane = "L3";
    cap.owning_plan = "26";
    cap.evidence = EvidenceState::Observed;
    check(g.add_node(cap), "harvest: observed capability added");

    Node orphan;
    orphan.id = "misc:row";
    orphan.kind = NodeKind::Symbol;
    orphan.evidence = EvidenceState::NoData;
    orphan.evidence_reason = "NODATA:no-parser";
    check(g.add_node(orphan), "harvest: orphan NoData node added");

    GapLedger ledger;
    const GapHarvestStats st = harvest_gaps(g, ledger, 123);
    check(st.inspected == 3, "harvest inspects every node");
    check(st.harvested == 1, "harvest admits the plane/plan gap");
    check(st.duplicate == 0, "first harvest has no duplicates");
    check(st.refused == 1 && st.refusals.size() == 1 &&
              st.refusals[0] == "CW_A26_ORPHAN_PROPOSAL:master_plane",
          "an orphan gap is refused by name, not dropped");
    check(st.nodata_reason.empty(), "a non-empty graph is measured");
    check(ledger.size() == 1, "one row lands in the ledger");
    const std::vector<GapRecord> rows = ledger.records();
    const GapRecord& r = rows.front();
    check(r.master_plane == "L3" && r.owning_plan == "26", "gap keeps its descent keys");
    check(r.description == "NODATA:no-receipt", "gap description is the typed absence");
    check(r.evidence_state() == "NODATA:no-receipt", "absent evidence stays NODATA:no-receipt");
    check(r.received_ns == 123, "caller timestamp is recorded");
    check(r.severity == GapSeverity::High, "requirement gap is high severity");
    check(r.reopen_condition.find("req:26:REQ-A26-04") != std::string::npos,
          "default reopen condition names the node");

    const GapHarvestStats again = harvest_gaps(g, ledger, 124);
    check(again.harvested == 0 && again.duplicate == 1,
          "re-harvest is idempotent by content id");
    check(ledger.size() == 1, "re-harvest adds no row");

    // A changed reason is a new row, not a rewrite of the old one.
    GapLedger changed_ledger;
    MacroArchGraph g2;
    Node changed = req;
    changed.evidence_reason = "NODATA:workspace-db-schema";
    check(g2.add_node(changed), "changed-reason node added");
    harvest_gaps(g2, changed_ledger, 1);
    MacroArchGraph g3;
    changed.evidence_reason = "NODATA:no-receipt";
    check(g3.add_node(changed), "restored-reason node added");
    harvest_gaps(g3, changed_ledger, 2);
    check(changed_ledger.size() == 2, "a changed reason appends a new gap row");

    // An evidence SHA already on the node is carried into the gap.
    MacroArchGraph g4;
    Node evidenced = req;
    evidenced.id = "req:evidenced";
    evidenced.attrs["evidence_sha256"] = kShaA;
    check(g4.add_node(evidenced), "evidenced node added");
    GapLedger l4;
    harvest_gaps(g4, l4);
    check(l4.records().front().evidence_state() == "OK:" + kShaA,
          "harvest carries an evidence SHA when present");

    MacroArchGraph empty;
    GapLedger l5;
    const GapHarvestStats none = harvest_gaps(empty, l5);
    check(none.inspected == 0 && none.nodata_reason == "NODATA:empty-mag",
          "an empty MAG is typed NODATA, not a silent zero");
}

} // namespace

int main() {
    test_vocabulary();
    test_admission();
    test_append_and_chain();
    test_reopen();
    test_persistence_and_determinism();
    test_tamper_and_replay();
    test_queries_and_summary();
    test_json_roundtrip();
    test_mag_harvest();

    if (g_failed != 0) {
        std::printf("%d/%d checks failed\n", g_failed, g_checks);
        return 1;
    }
    std::printf("all %d checks passed\n", g_checks);
    return 0;
}
