#include "cyber/operator_inbox.hpp"

#include "cyber/json_lite.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "harness_root.hpp"

#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::inbox;

namespace {

int g_fail = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";         \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

fs::path fresh_dir(const char* name) {
    static int counter = 0;
    const fs::path dir = fs::temp_directory_path() /
                         (std::string("cyber_inbox_") + name + "_" +
                          std::to_string(++counter));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

void cleanup(const fs::path& dir) {
    std::error_code ec;
    fs::remove_all(dir, ec);
}

bool only_db_files(const fs::path& dir, const std::string& stem) {
    bool ok = true;
    for (const auto& entry : fs::directory_iterator(dir)) {
        const std::string name = entry.path().filename().string();
        if (name.rfind(stem, 0) != 0) {
            std::cerr << "unexpected file written: " << entry.path() << "\n";
            ok = false;
        }
    }
    return ok;
}

void print_pending(const OperatorInbox& inbox, const char* title) {
    std::cout << "\n" << title << "\n";
    std::cout << "rank priority state   id                        text\n";
    int rank = 1;
    for (const Question& q : inbox.pending()) {
        std::cout << rank++ << "    " << q.priority << "        " << inbox.state_of(q.id)
                  << "  " << q.id << "  " << q.text << "\n";
    }
}

bool test_ask_answer_pending() {
    const fs::path dir = fresh_dir("order");
    const std::string db = (dir / "inbox.db").string();
    {
        OperatorInbox inbox(db);
        const AskResult low = inbox.ask("low question", "ctx", "proj", 1);
        const AskResult high = inbox.ask("high question", "ctx", "proj", 9);
        const AskResult mid = inbox.ask("mid question", "ctx", "proj", 5);
        CHECK(low.created && high.created && mid.created);

        auto p = inbox.pending();
        CHECK(p.size() == 3);
        CHECK(p[0].id == high.question.id);
        CHECK(p[1].id == mid.question.id);
        CHECK(p[2].id == low.question.id);
        print_pending(inbox, "inbox pending order (priority desc, age asc)");

        CHECK(inbox.answer(mid.question.id, "the middle answer"));
        CHECK(!inbox.answer(mid.question.id, "second answer is refused"));

        p = inbox.pending();
        CHECK(p.size() == 2);
        CHECK(p[0].id == high.question.id);
        CHECK(p[1].id == low.question.id);

        const auto got = inbox.get(mid.question.id);
        CHECK(got.has_value());
        CHECK(got->answer == "the middle answer");
        CHECK(got->answered_ns > 0);
        CHECK(inbox.state_of(mid.question.id) == "answered");
        CHECK(inbox.state_of("q_missing") == "missing");
        CHECK(!inbox.answer("q_missing", "x"));
    }
    CHECK(only_db_files(dir, "inbox.db"));
    cleanup(dir);
    return true;
}

bool test_dedupe() {
    const fs::path dir = fresh_dir("dedupe");
    const std::string db = (dir / "inbox.db").string();
    {
        OperatorInbox inbox(db);
        const AskResult a = inbox.ask("What   is the PLAN?", "c", "p");
        const AskResult b = inbox.ask("  what is the plan?  ", "other", "p");
        CHECK(a.created);
        CHECK(!b.created);
        CHECK(a.question.id == b.question.id);
        CHECK(inbox.count() == 1);

        CHECK(inbox.answer(a.question.id, "plan is X"));
        const AskResult c = inbox.ask("what is the plan?", "c", "p");
        CHECK(c.created);
        CHECK(c.question.id != a.question.id);
        CHECK(inbox.count() == 2);
    }
    cleanup(dir);
    return true;
}

bool test_decomposition() {
    const fs::path dir = fresh_dir("decompose");
    const std::string db = (dir / "inbox.db").string();
    {
        OperatorInbox inbox(db);
        const AskResult parent = inbox.ask("How do we proceed?", "root context", "proj-a", 2);
        const std::vector<Question> kids = inbox.decompose_answer(
            parent.question.id,
            "1. build the inbox\n2. claim the lanes\n- write the tests\ncontinuation of tests");
        CHECK(kids.size() == 3);
        CHECK(kids[0].text == "build the inbox");
        CHECK(kids[1].text == "claim the lanes");
        CHECK(kids[2].text == "write the tests continuation of tests");
        CHECK(kids[0].project == "proj-a");
        CHECK(kids[0].context.find(parent.question.id) != std::string::npos);
        CHECK(inbox.state_of(parent.question.id) == "answered");
        CHECK(inbox.pending().size() == 3);

        /* An answered parent cannot decompose again. */
        CHECK(inbox.decompose_answer(parent.question.id, "1. nope").empty());

        /* Prose answers become a single item. */
        const AskResult prose = inbox.ask("Prose parent?", "c", "p");
        const std::vector<Question> one =
            inbox.decompose_answer(prose.question.id, "just do the thing");
        CHECK(one.size() == 1);
        CHECK(one[0].text == "just do the thing");

        /* Empty answers are not answers. */
        const AskResult empty = inbox.ask("Empty parent?", "c", "p");
        CHECK(inbox.decompose_answer(empty.question.id, "   ").empty());
        CHECK(inbox.state_of(empty.question.id) == "open");
    }
    cleanup(dir);
    return true;
}

bool test_expiry() {
    const fs::path dir = fresh_dir("expire");
    const std::string db = (dir / "inbox.db").string();
    {
        OperatorInbox inbox(db);
        const AskResult q = inbox.ask("Will anybody answer?", "c", "p");
        CHECK(inbox.expire(q.question.id, ExpireReason::Stale, "operator left"));
        CHECK(inbox.state_of(q.question.id) == "expired");
        CHECK(inbox.expiry_reason(q.question.id) == "stale");
        CHECK(inbox.pending().empty());
        CHECK(!inbox.answer(q.question.id, "too late"));
        CHECK(!inbox.expire(q.question.id, ExpireReason::Cancelled));
        CHECK(inbox.expiry_reason(q.question.id) == "stale");
        CHECK(inbox.count_in_state("expired") == 1);
        CHECK(inbox.count_in_state("open") == 0);
        CHECK(inbox.expiry_reason("q_missing").empty());
    }
    cleanup(dir);
    return true;
}

bool test_wait_cursor() {
    const fs::path dir = fresh_dir("cursor");
    const std::string db = (dir / "inbox.db").string();
    {
        OperatorInbox inbox(db);
        WaitCursor cursor;
        const AskResult a = inbox.ask("cursor a", "c", "p", 1);
        const AskResult b = inbox.ask("cursor b", "c", "p", 5);

        auto first = inbox.poll(cursor);
        CHECK(first.has_value() && first->id == b.question.id);
        auto second = inbox.poll(cursor);
        CHECK(second.has_value() && second->id == a.question.id);
        CHECK(!inbox.poll(cursor).has_value());

        const AskResult c = inbox.ask("cursor c", "c", "p", 0);
        auto third = inbox.poll(cursor);
        CHECK(third.has_value() && third->id == c.question.id);
    }
    cleanup(dir);
    return true;
}

bool test_persistence_and_receipt() {
    const fs::path dir = fresh_dir("persist");
    const std::string db = (dir / "inbox.db").string();
    std::string receipt;
    std::string answered_id;
    std::string expired_id;
    {
        OperatorInbox inbox(db);
        const AskResult a = inbox.ask("persisted question", "ctx", "proj", 4);
        const AskResult b = inbox.ask("expired question", "ctx", "proj", 7);
        answered_id = a.question.id;
        expired_id = b.question.id;
        CHECK(inbox.answer(answered_id, "kept answer"));
        CHECK(inbox.expire(expired_id, ExpireReason::Superseded));
        receipt = inbox.canonical_receipt();
        CHECK(receipt.size() == 64);

        /* A mutation changes the receipt. */
        const AskResult c = inbox.ask("new question", "ctx", "proj");
        CHECK(inbox.canonical_receipt() != receipt);
        CHECK(inbox.expire(c.question.id, ExpireReason::Cancelled));
        CHECK(inbox.canonical_receipt() != receipt);
        receipt = inbox.canonical_receipt();
    }
    CHECK(only_db_files(dir, "inbox.db"));
    {
        OperatorInbox inbox(db);
        CHECK(inbox.canonical_receipt() == receipt);
        const auto a = inbox.get(answered_id);
        CHECK(a.has_value() && a->answer == "kept answer");
        CHECK(inbox.state_of(answered_id) == "answered");
        CHECK(inbox.state_of(expired_id) == "expired");
        CHECK(inbox.expiry_reason(expired_id) == "superseded");
        CHECK(inbox.count() == 3);
        CHECK(inbox.pending().empty());
    }
    cleanup(dir);
    return true;
}

/* ------------------------------------------------------------------------- */
/* CW_30_18 cut-wire: VoI autonomy-first admission + digest batching.         */

std::string fixture_path(const char* name) {
    if (const char* env = std::getenv("CYBER_P30CWD_FIXTURE"); env != nullptr && *env != '\0') {
        return std::string(env);
    }
    return (fs::path(test_support::harness_root()) / "tests" / "fixtures" / name).string();
}

fs::path case_dir(const char* tag) {
    const fs::path dir = fs::path("/tmp/opencode") /
                         ("p30cwd_inbox_" + std::string(tag) + "_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

bool write_memory_db(const fs::path& path, const std::vector<std::pair<std::string, std::string>>& rows) {
    sqlite3* db = nullptr;
    const auto& api = cyber::sqlite::Api::get();
    if (api.open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) !=
            SQLITE_OK ||
        db == nullptr) {
        return false;
    }
    char* msg = nullptr;
    const bool schema =
        api.exec(db, "CREATE TABLE IF NOT EXISTS records(text TEXT, role TEXT, ts_ms INTEGER);",
                 nullptr, nullptr, &msg) == SQLITE_OK;
    if (msg != nullptr) api.free(msg);
    bool ok = schema;
    std::int64_t ts = 1;
    for (const auto& [role, text] : rows) {
        if (!ok) break;
        sqlite3_stmt* st = nullptr;
        if (api.prepare_v2(db, "INSERT INTO records(text, role, ts_ms) VALUES(?1,?2,?3);", -1, &st,
                          nullptr) != SQLITE_OK) {
            ok = false;
            break;
        }
        api.bind_text(st, 1, text.c_str(), -1, CYBER_SQLITE_TRANSIENT);
        api.bind_text(st, 2, role.c_str(), -1, CYBER_SQLITE_TRANSIENT);
        api.bind_int64(st, 3, ts++);
        ok = api.step(st) == SQLITE_DONE;
        api.finalize(st);
    }
    ok = api.close_v2(db) == SQLITE_OK && ok;
    return ok;
}

bool case_voi_autonomy_filter_and_digest_batch() {
    const int before = g_fail;
    const std::string fixture = fixture_path("operator_inbox_answered_in_mem.json");
    std::ifstream in(fixture, std::ios::binary);
    if (!in) {
        std::cerr << "NODATA:fixture-unreadable:" << fixture << "\n";
        return false;
    }
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        std::cerr << "NODATA:fixture-parse:" << cyber::json::parse_error_name(parsed.error)
                  << "@" << parsed.offset << "\n";
        return false;
    }
    const cyber::json::Value& doc = parsed.value;

    std::string answered_q;
    std::string card_context;
    std::string exhausted;
    std::vector<std::string> blocking;
    std::vector<std::string> burst;
    std::vector<std::pair<std::string, std::string>> memory_rows;
    if (!cyber::json::read_string(doc, "already_answered_question", &answered_q) ||
        !cyber::json::read_string(doc, "complete_card_context", &card_context) ||
        !cyber::json::read_string(doc, "exhausted_context", &exhausted) ||
        !cyber::json::read_strings(doc, "blocking_questions", &blocking) ||
        !cyber::json::read_strings(doc, "digest_burst", &burst)) {
        std::cerr << "NODATA:fixture-fields\n";
        return false;
    }
    if (const cyber::json::Value* records = doc.find("memory_records");
        records != nullptr && records->kind == cyber::json::Value::Kind::Array) {
        for (const cyber::json::Value& row : records->items) {
            std::string role;
            std::string body;
            if (cyber::json::read_string(row, "role", &role) &&
                cyber::json::read_string(row, "text", &body)) {
                memory_rows.emplace_back(role, body);
            }
        }
    }
    if (!memory_rows.empty() && !answered_q.empty()) {
        /* 1. Autonomy-first: a question already answered by durable memory
         * never enters the inbox. */
        const fs::path dir = case_dir("mem");
        const bool seeded = write_memory_db(dir / "project_memory.db", memory_rows);
        CHECK(seeded);
        if (seeded) {
            OperatorInbox inbox((dir / "inbox.db").string());
            CHECK(inbox.is_open());
            const AskResult a = inbox.ask(answered_q, "ctx", "proj", 0);
            CHECK(!a.created);
            CHECK(a.question.id.rfind("auto:", 0) == 0);
            CHECK(a.question.answer.find("staging host alpha") != std::string::npos);
            CHECK(inbox.count() == 0);
        }
        cleanup(dir);
    } else {
        CHECK(false);
    }

    /* 2. VoI gate + digest batching in a directory with no sibling stores, so
     * the "autonomous paths exhausted" count is exactly what the caller
     * declares in the context envelope. */
    const fs::path dir = case_dir("voi");
    {
        OperatorInbox inbox((dir / "inbox.db").string());
        CHECK(inbox.is_open());
        CHECK(blocking.size() >= 4);
        if (blocking.size() >= 4) {
            const AskResult one =
                inbox.ask(blocking[0], card_context + "\nexhausted:project_memory", "proj-b", 50);
            CHECK(one.question.text.rfind("digest (", 0) == 0);
            CHECK(one.question.priority < 50);
            CHECK(inbox.count() == 1);

            const std::string two_paths = card_context + "\n" + exhausted;
            const AskResult two = inbox.ask(blocking[1], two_paths, "proj-b", 50);
            CHECK(two.created);
            CHECK(two.question.priority == 50);
            /* The admitted card is decision-only: the envelope rides with it. */
            CHECK(two.question.context.find("fork:") != std::string::npos);
            CHECK(two.question.context.find("option:") != std::string::npos);
            CHECK(two.question.context.find("default:") != std::string::npos);
            CHECK(two.question.context.find("timeout:") != std::string::npos);
            const AskResult three = inbox.ask(blocking[2], two_paths, "proj-b", 50);
            CHECK(three.created);
            /* Rate budget is 2/hour: the third complete interrupt in the same
             * hour is deferred into the digest, never dropped. */
            const AskResult four = inbox.ask(blocking[3], two_paths, "proj-b", 50);
            CHECK(!four.created);
            CHECK(four.question.id == one.question.id);

            /* 3. A 10-question burst collapses into the ONE digest card. */
            std::vector<std::string> ten = burst;
            while (ten.size() < 10) {
                ten.push_back("burst extra " + std::to_string(ten.size() + 1) +
                              ": low-urgency fork question");
            }
            CHECK(ten.size() == 10);
            for (const std::string& q : ten) {
                const AskResult r = inbox.ask(q, card_context, "proj-b", 50);
                CHECK(!r.created);
                CHECK(r.question.id == one.question.id);
            }
            const auto digest = inbox.get(one.question.id);
            CHECK(digest.has_value());
            if (digest.has_value()) {
                for (const std::string& q : ten) {
                    CHECK(digest->text.find(q) != std::string::npos);
                }
                CHECK(digest->text.find(blocking[3]) != std::string::npos);
            }
            std::size_t digest_cards = 0;
            for (const Question& q : inbox.pending()) {
                if (q.text.rfind("digest (", 0) == 0) ++digest_cards;
            }
            CHECK(digest_cards == 1);
            CHECK(inbox.count() == 3);
        }
    }
    cleanup(dir);
    return g_fail == before;
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else {
            std::cerr << "usage: " << argv[0] << " [--case <name>]\n";
            return 2;
        }
    }
    if (!case_name.empty()) {
        if (case_name == "voi_autonomy_filter_and_digest_batch") {
            if (case_voi_autonomy_filter_and_digest_batch()) {
                std::cout << "PASS:" << case_name << "\n";
                return 0;
            }
            std::cerr << "RED:inbox:unexhausted-question-spam-or-ungrounded-causal\n";
            return 1;
        }
        std::cerr << "NODATA:unknown-case:" << case_name << "\n";
        return 2;
    }
    test_ask_answer_pending();
    test_dedupe();
    test_decomposition();
    test_expiry();
    test_wait_cursor();
    test_persistence_and_receipt();

    if (g_fail != 0) {
        std::cerr << "\noperator_inbox: " << g_fail << " check(s) failed\n";
        return 1;
    }
    std::cout << "\noperator_inbox: all checks passed\n";
    return 0;
}
