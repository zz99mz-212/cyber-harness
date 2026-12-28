#include "cyber/task_sources.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/macro_graph.hpp"

namespace fs = std::filesystem;
using cyber::tasks::SourceKind;
using cyber::tasks::SourcedTask;
using cyber::tasks::TaskClaimLedger;
using cyber::tasks::TaskSource;
using cyber::tasks::TaskSourceRegistry;

namespace {

int g_fail = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";         \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

fs::path base_dir() {
    const fs::path approved = "/tmp/opencode";
    if (fs::is_directory(approved)) return approved;
    return fs::temp_directory_path();
}

fs::path fresh_dir(const char* name) {
    static int counter = 0;
    const fs::path dir = base_dir() / (std::string("cyber_tasksrc_") + name + "_" +
                                       std::to_string(++counter));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

void write_file(const fs::path& path, std::string_view text) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

void exec_sql(const fs::path& db, const std::string& sql) {
    sqlite3* raw = nullptr;
    if (sqlite3_open(db.string().c_str(), &raw) != SQLITE_OK) {
        std::cerr << "FAIL sqlite open " << db << "\n";
        ++g_fail;
        if (raw != nullptr) sqlite3_close(raw);
        return;
    }
    char* message = nullptr;
    if (sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, &message) != SQLITE_OK) {
        std::cerr << "FAIL sql exec: " << (message != nullptr ? message : "?") << "\n";
        ++g_fail;
        if (message != nullptr) sqlite3_free(message);
    }
    sqlite3_close(raw);
}

/* nine-column .cyber/goals.tsv row */
std::string tsv_row(const std::string& id, const std::string& statement) {
    return id + "\tL2\tplan-1\tsrc/x.cpp\tsym\t" + statement + "\t\t\t\n";
}

const SourcedTask* find_by_text(const std::vector<SourcedTask>& tasks, const std::string& text) {
    for (const SourcedTask& t : tasks) {
        if (t.text == text) return &t;
    }
    return nullptr;
}

bool has_nodata(const std::vector<std::string>& nodata, const std::string& needle) {
    return std::any_of(nodata.begin(), nodata.end(), [&](const std::string& n) {
        return n.find(needle) != std::string::npos;
    });
}

bool same_tasks(const std::vector<SourcedTask>& a, const std::vector<SourcedTask>& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].id != b[i].id || a[i].text != b[i].text || a[i].project != b[i].project ||
            a[i].origin != b[i].origin || a[i].kind != b[i].kind || a[i].sha256 != b[i].sha256) {
            return false;
        }
    }
    return true;
}

void print_tasks(const char* label, const std::vector<SourcedTask>& tasks) {
    std::cout << "\n" << label << "\n";
    std::cout << std::left << std::setw(22) << "source" << std::setw(18) << "kind"
              << std::setw(40) << "id" << "text\n";
    for (const SourcedTask& t : tasks) {
        std::cout << std::left << std::setw(22) << t.origin << std::setw(18)
                  << cyber::tasks::to_string(t.kind) << std::setw(40) << t.id << t.text << "\n";
    }
}

/* 1. Two sources carrying the same task yield one task. */
void test_dedupe_across_sources() {
    const fs::path dir = fresh_dir("dedupe");
    write_file(dir / "a.tsv", tsv_row("a1", "shared task") + tsv_row("a2", "alpha task"));
    write_file(dir / "b.tsv", tsv_row("b1", "shared task") + tsv_row("b2", "beta task"));

    TaskSourceRegistry reg;
    CHECK(reg.add({"dedupe-a", (dir / "a.tsv").string(), SourceKind::GoalsTsv, true}));
    CHECK(reg.add({"dedupe-b", (dir / "b.tsv").string(), SourceKind::GoalsTsv, true}));

    std::vector<std::string> nodata;
    std::string err;
    const std::vector<SourcedTask> tasks = reg.pull(0, &nodata, &err);
    CHECK(err.empty());
    CHECK(nodata.empty());
    CHECK(tasks.size() == 3);
    int shared = 0;
    for (const SourcedTask& t : tasks) shared += t.text == "shared task" ? 1 : 0;
    CHECK(shared == 1);
    const SourcedTask* survivor = find_by_text(tasks, "shared task");
    CHECK(survivor != nullptr);
    if (survivor != nullptr) CHECK(survivor->origin == "dedupe-a");
    print_tasks("dedupe (two TSV sources, shared task)", tasks);
}

/* 2. A missing database is a typed NODATA, not an empty success. */
void test_missing_db_is_nodata() {
    const fs::path dir = fresh_dir("missing");
    TaskSourceRegistry reg;
    CHECK(reg.add({"missing-db", (dir / "nope.db").string(), SourceKind::GoalsDb, true}));

    std::vector<std::string> nodata;
    std::string err;
    const std::vector<SourcedTask> tasks = reg.pull(0, &nodata, &err);
    CHECK(tasks.empty());
    CHECK(err.empty());
    CHECK(nodata.size() == 1);
    CHECK(has_nodata(nodata, "NODATA:missing-db:missing"));
    for (const std::string& n : nodata) std::cout << "nodata: " << n << "\n";
}

/* 3. A disabled source is never opened. */
void test_disabled_source_not_read() {
    const fs::path dir = fresh_dir("disabled");
    TaskSourceRegistry reg;
    CHECK(reg.add({"offline", (dir / "absent.db").string(), SourceKind::GoalsDb, false}));
    CHECK(reg.add({"prompt", (dir / "prompt.txt").string(), SourceKind::OperatorPrompt, true}));
    write_file(dir / "prompt.txt", "do the next thing\n");

    std::vector<std::string> nodata;
    std::string err;
    const std::vector<SourcedTask> tasks = reg.pull(0, &nodata, &err);
    CHECK(err.empty());
    CHECK(tasks.size() == 1);
    CHECK(has_nodata(nodata, "offline") == false);
    CHECK(nodata.empty());
    print_tasks("disabled (GoalsDb disabled, prompt enabled)", tasks);
}

/* 4. since_ns filters on a row's own timestamp. */
void test_since_filters() {
    const fs::path dir = fresh_dir("since");
    const fs::path db = dir / "goals.db";
    exec_sql(db,
             "CREATE TABLE goals(id TEXT PRIMARY KEY, statement TEXT NOT NULL,"
             " master_plane TEXT, owning_plan TEXT, target_file TEXT, target_symbol TEXT,"
             " state TEXT NOT NULL, created_ns INTEGER NOT NULL DEFAULT 0,"
             " updated_ns INTEGER NOT NULL DEFAULT 0);"
             "INSERT INTO goals(id,statement,owning_plan,state,created_ns,updated_ns)"
             " VALUES('g-old','old task','p','Active',100,0),"
             "        ('g-new','new task','p','Active',200,0);");

    TaskSourceRegistry reg;
    CHECK(reg.add({"goals", db.string(), SourceKind::GoalsDb, true}));

    std::vector<std::string> nodata;
    std::string err;
    const std::vector<SourcedTask> all = reg.pull(0, &nodata, &err);
    CHECK(all.size() == 2);
    const std::vector<SourcedTask> recent = reg.pull(150, &nodata, &err);
    CHECK(recent.size() == 1);
    if (!recent.empty()) CHECK(recent.front().text == "new task");
    CHECK(find_by_text(recent, "old task") == nullptr);
    print_tasks("since_ns=150 (GoalsDb rows at 100 and 200)", recent);
}

/* 5. Repeated pulls of the same state are byte-for-byte equivalent. */
void test_determinism() {
    const fs::path dir = fresh_dir("determinism");
    write_file(dir / "a.tsv", tsv_row("a1", "zeta task") + tsv_row("a2", "alpha task"));
    write_file(dir / "prompt.txt", "operator prompt\n");

    TaskSourceRegistry reg;
    CHECK(reg.add({"z-source", (dir / "a.tsv").string(), SourceKind::GoalsTsv, true}));
    CHECK(reg.add({"a-source", (dir / "prompt.txt").string(), SourceKind::OperatorPrompt, true}));

    std::vector<std::string> nodata_a;
    std::vector<std::string> nodata_b;
    std::string err;
    const std::vector<SourcedTask> first = reg.pull(0, &nodata_a, &err);
    const std::vector<SourcedTask> second = reg.pull(0, &nodata_b, &err);
    CHECK(same_tasks(first, second));
    CHECK(nodata_a == nodata_b);
    print_tasks("determinism (two pulls)", first);
}

/* 6. The MAG source reads a real serialized MacroArchGraph. */
void test_mag_fixture() {
    const fs::path dir = fresh_dir("mag");
    cyber::arch::MacroArchGraph graph;
    const auto add = [&](const std::string& id, const std::string& name,
                         cyber::arch::NodeKind kind, cyber::arch::EvidenceState evidence,
                         const std::string& plane, const std::string& reason) {
        cyber::arch::Node node;
        node.id = id;
        node.name = name;
        node.kind = kind;
        node.evidence = evidence;
        node.master_plane = plane;
        node.evidence_reason = reason;
        std::string node_err;
        CHECK(graph.add_node(std::move(node), &node_err));
    };
    add("goal:1", "Wire the task sources", cyber::arch::NodeKind::Goal,
        cyber::arch::EvidenceState::Observed, "L2", "");
    add("work:1", "Add the inbox reader", cyber::arch::NodeKind::WorkItem,
        cyber::arch::EvidenceState::Observed, "L3", "");
    add("comp:gap", "Missing bus reader", cyber::arch::NodeKind::Component,
        cyber::arch::EvidenceState::NoData, "L4", "no-production-call-path");
    add("comp:ok", "Healthy component", cyber::arch::NodeKind::Component,
        cyber::arch::EvidenceState::Observed, "L4", "");
    write_file(dir / "mag.json", graph.to_json());

    TaskSourceRegistry reg;
    CHECK(reg.add({"mag", (dir / "mag.json").string(), SourceKind::Mag, true}));
    std::vector<std::string> nodata;
    std::string err;
    const std::vector<SourcedTask> tasks = reg.pull(0, &nodata, &err);
    CHECK(err.empty());
    CHECK(nodata.empty());
    CHECK(tasks.size() == 3);
    CHECK(find_by_text(tasks, "Wire the task sources") != nullptr);
    CHECK(find_by_text(tasks, "Add the inbox reader") != nullptr);
    CHECK(find_by_text(tasks, "Missing bus reader (no-production-call-path)") != nullptr);
    CHECK(find_by_text(tasks, "Healthy component") == nullptr);
    print_tasks("MAG fixture (Goal + WorkItem + NoData component)", tasks);
}

/* 8. Output order depends on the source set, not on registration order. */
void test_ordering_independent_of_registration_order() {
    const fs::path dir = fresh_dir("order");
    write_file(dir / "z.tsv", tsv_row("z1", "zeta task"));
    write_file(dir / "a.tsv", tsv_row("a1", "alpha task"));
    write_file(dir / "prompt.txt", "operator prompt\n");

    TaskSourceRegistry forward;
    CHECK(forward.add({"z-source", (dir / "z.tsv").string(), SourceKind::GoalsTsv, true}));
    CHECK(forward.add({"a-source", (dir / "prompt.txt").string(), SourceKind::OperatorPrompt, true}));
    CHECK(forward.add({"m-source", (dir / "a.tsv").string(), SourceKind::GoalsTsv, true}));

    TaskSourceRegistry reverse;
    CHECK(reverse.add({"m-source", (dir / "a.tsv").string(), SourceKind::GoalsTsv, true}));
    CHECK(reverse.add({"a-source", (dir / "prompt.txt").string(), SourceKind::OperatorPrompt, true}));
    CHECK(reverse.add({"z-source", (dir / "z.tsv").string(), SourceKind::GoalsTsv, true}));

    std::vector<std::string> nodata_a;
    std::vector<std::string> nodata_b;
    std::string err;
    const std::vector<SourcedTask> a = forward.pull(0, &nodata_a, &err);
    const std::vector<SourcedTask> b = reverse.pull(0, &nodata_b, &err);
    CHECK(a.size() == 3);
    CHECK(same_tasks(a, b));
    CHECK(nodata_a == nodata_b);
    /* The declared order is (kind, id): goals-tsv before operator-prompt. */
    CHECK(a[0].kind == SourceKind::GoalsTsv && a[1].kind == SourceKind::GoalsTsv &&
          a[2].kind == SourceKind::OperatorPrompt);
    CHECK(a[0].id < a[1].id);
    print_tasks("ordering (reverse registration order)", b);
}

/* 9. A NODATA source is typed and skipped; the other sources still deliver. */
void test_nodata_source_skipped_others_proceed() {
    const fs::path dir = fresh_dir("nodata");
    write_file(dir / "ok.tsv", tsv_row("ok1", "task one") + tsv_row("ok2", "task two"));
    write_file(dir / "prompt.txt", "prompt task\n");

    TaskSourceRegistry reg;
    CHECK(reg.add({"broken", (dir / "absent.db").string(), SourceKind::GoalsDb, true}));
    CHECK(reg.add({"tsv", (dir / "ok.tsv").string(), SourceKind::GoalsTsv, true}));
    CHECK(reg.add({"prompt", (dir / "prompt.txt").string(), SourceKind::OperatorPrompt, true}));

    std::vector<std::string> nodata;
    std::string err;
    const std::vector<SourcedTask> tasks = reg.pull(0, &nodata, &err);
    CHECK(err.empty());
    CHECK(tasks.size() == 3);
    CHECK(find_by_text(tasks, "task one") != nullptr);
    CHECK(find_by_text(tasks, "task two") != nullptr);
    CHECK(find_by_text(tasks, "prompt task") != nullptr);
    CHECK(nodata.size() == 1);
    CHECK(nodata[0] == "NODATA:broken:missing");
    print_tasks("nodata (broken GoalsDb skipped, TSV + prompt delivered)", tasks);
}

/* 10. A task id is claimed at most once: the claim is durable, so a second
 * pull, a second handle or a restart can never dispatch it again. */
void test_claim_idempotent() {
    const fs::path dir = fresh_dir("claim");
    write_file(dir / "tasks.tsv",
               tsv_row("t1", "first task") + tsv_row("t2", "second task") +
                   tsv_row("t3", "third task"));

    TaskSourceRegistry reg;
    CHECK(reg.add({"tsv", (dir / "tasks.tsv").string(), SourceKind::GoalsTsv, true}));
    std::vector<std::string> nodata;
    std::string err;
    const std::vector<SourcedTask> tasks = reg.pull(0, &nodata, &err);
    CHECK(tasks.size() == 3);

    const fs::path  claims_db = dir / "claims.db";
    TaskClaimLedger claims;
    CHECK(claims.open(claims_db.string(), err));
    CHECK(claims.is_open());

    std::vector<std::string> skipped;
    const std::vector<SourcedTask> first = claims.claim(tasks, &skipped, &err);
    CHECK(err.empty());
    CHECK(first.size() == 3);
    CHECK(skipped.empty());
    CHECK(claims.size() == 3);

    skipped.clear();
    const std::vector<SourcedTask> second = claims.claim(tasks, &skipped, &err);
    CHECK(second.empty());
    CHECK(skipped.size() == 3);
    for (const std::string& s : skipped) CHECK(s.rfind("claimed:", 0) == 0);
    CHECK(claims.size() == 3);

    CHECK(claims.is_claimed(tasks[0].id));
    CHECK(!claims.is_claimed("not-a-task"));

    /* A second handle on the same store sees the committed claims. */
    TaskClaimLedger other;
    CHECK(other.open(claims_db.string(), err));
    CHECK(!other.claim(tasks[0].id, err));
    CHECK(err.empty());
    CHECK(other.claim("fresh-id", err));
    CHECK(other.size() == 4);

    /* A restart of the process reopens the same store: still claimed. */
    claims.close();
    CHECK(claims.open(claims_db.string(), err));
    CHECK(!claims.claim(tasks[1].id, err));
    CHECK(claims.size() == 4);

    /* Duplicate ids inside one batch are dispatched once. */
    SourcedTask dup_a = tasks[0];
    dup_a.text        = "different text, same id";
    std::vector<SourcedTask> batch{dup_a, tasks[0]};
    skipped.clear();
    const std::vector<SourcedTask> deduped = claims.claim(batch, &skipped, &err);
    CHECK(deduped.empty());
    CHECK(skipped.size() == 2);

    /* An empty id is a typed refusal, never a silent claim. */
    err.clear();
    CHECK(!claims.claim("", err));
    CHECK(err == "empty-id");
}

/* 7. Gap-ledger JSONL parses valid lines and counts malformed ones. */
void test_gap_ledger_jsonl() {
    const fs::path dir = fresh_dir("gap");
    write_file(dir / "gaps.jsonl",
               "{\"op\":\"gap\",\"id\":\"gap-1\",\"capability\":\"cap.one\","
               "\"evidence\":\"ev one\",\"project\":\"proj\",\"target_module\":\"m\"}\n"
               "this is not json\n"
               "{\"op\":\"gap\",\"id\":\"gap-2\",\"capability\":\"cap.two\","
               "\"evidence\":\"ev two\",\"project\":\"proj2\",\"target_module\":\"m\"}\n"
               "{\"op\":\"gap\",\"evidence\":\"no id and no capability\"}\n");

    TaskSourceRegistry reg;
    CHECK(reg.add({"gaps", (dir / "gaps.jsonl").string(), SourceKind::GapLedger, true}));
    std::vector<std::string> nodata;
    std::string err;
    const std::vector<SourcedTask> tasks = reg.pull(0, &nodata, &err);
    CHECK(err.empty());
    CHECK(tasks.size() == 2);
    CHECK(find_by_text(tasks, "cap.one: ev one") != nullptr);
    CHECK(find_by_text(tasks, "cap.two: ev two") != nullptr);
    CHECK(has_nodata(nodata, "NODATA:gaps:malformed-lines:2"));
    for (const std::string& n : nodata) std::cout << "nodata: " << n << "\n";
    print_tasks("gap ledger (2 valid JSONL rows, 2 malformed)", tasks);
}

} // namespace

int main() {
    test_dedupe_across_sources();
    test_missing_db_is_nodata();
    test_disabled_source_not_read();
    test_since_filters();
    test_determinism();
    test_mag_fixture();
    test_gap_ledger_jsonl();
    test_ordering_independent_of_registration_order();
    test_nodata_source_skipped_others_proceed();
    test_claim_idempotent();

    if (g_fail != 0) {
        std::cerr << "\n" << g_fail << " check(s) failed\n";
        return 1;
    }
    std::cout << "\nall task-source checks passed\n";
    return 0;
}
