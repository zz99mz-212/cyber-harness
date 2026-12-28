#include "cyber/session_bus.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/universal_memory.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

int g_fail = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";    \
            ++g_fail;                                                   \
        }                                                               \
    } while (0)

using cyber::bus::Finding;
using cyber::bus::FindingKind;
using cyber::bus::SessionBus;

void cleanup(const std::string& path) {
    std::remove(path.c_str());
    std::remove((path + "-wal").c_str());
    std::remove((path + "-shm").c_str());
}

std::string short_id(const std::string& id) { return id.substr(0, 12); }

const Finding* find_by_id(const std::vector<Finding>& rows, const std::string& id) {
    for (const auto& f : rows) {
        if (f.id == id) return &f;
    }
    return nullptr;
}

Finding make(std::string session, std::string project, std::string topic, std::string text,
             FindingKind kind, uint64_t created_ns, std::string evidence = "",
             std::vector<std::string> tags = {}, std::string supersedes = "") {
    Finding f;
    f.session = std::move(session);
    f.project = std::move(project);
    f.topic = std::move(topic);
    f.text = std::move(text);
    f.kind = kind;
    f.created_ns = created_ns;
    f.evidence = std::move(evidence);
    f.tags = std::move(tags);
    f.supersedes = std::move(supersedes);
    return f;
}

void print_inbox(const std::vector<Finding>& rows, const std::string& session, uint64_t cursor) {
    std::cout << "\ninbox session=" << session << " cursor=" << cursor << "\n";
    std::cout << "created_ns  kind        session  topic           text\n";
    for (const auto& f : rows) {
        std::cout << f.created_ns << "  " << cyber::bus::to_string(f.kind);
        for (std::size_t i = std::string(cyber::bus::to_string(f.kind)).size(); i < 12; ++i) {
            std::cout << ' ';
        }
        std::cout << f.session << "        " << f.topic;
        for (std::size_t i = f.topic.size(); i < 16; ++i) std::cout << ' ';
        std::cout << f.text << "\n";
    }
}

/* ---------------------------------------------------------------------------
 * Conflicts differential: the shipped hash-bucketed prefix filter against a
 * naive all-pairs reference over the same ledger rows.
 * ------------------------------------------------------------------------- */

std::set<std::string> ref_tokens(std::string_view in) {
    std::set<std::string> out;
    std::string cur;
    for (const unsigned char c : in) {
        if (std::isalnum(c)) {
            cur.push_back(static_cast<char>(std::tolower(c)));
        } else if (!cur.empty()) {
            out.insert(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.insert(cur);
    return out;
}

/* The documented polarity heuristic, written independently: a Failure is
 * negative, and so is text carrying a negation word. */
bool ref_negative(const Finding& f) {
    if (f.kind == FindingKind::Failure) return true;
    static const std::set<std::string> kNegations = {
        "not",    "no",       "never",   "cannot",  "cant",     "false",
        "wrong",  "unsafe",   "broken",  "impossible", "fails", "failed",
        "failure", "reject",  "rejected", "denied", "invalid",  "deadlock",
        "deadlocks", "contradiction", "contradicts"};
    for (const auto& t : ref_tokens(f.text)) {
        if (kNegations.count(t) != 0) return true;
    }
    return false;
}

/* Every same-topic pair with opposite polarity, Jaccard >= 0.5 and no
 * supersede ancestry between them - the definition conflicts() must realize,
 * computed the obvious O(N^2) way.  Returned as oriented id pairs (earlier
 * finding first) sorted exactly like the public result. */
std::vector<std::pair<std::string, std::string>> naive_conflicts(
    const std::vector<Finding>& all) {
    std::map<std::string, std::string> parent;
    for (const auto& f : all) parent[f.id] = f.supersedes;
    const auto reaches = [&parent](const std::string& from, const std::string& target) {
        std::set<std::string> seen;
        std::string cur = from;
        while (!cur.empty() && seen.insert(cur).second) {
            const auto it = parent.find(cur);
            if (it == parent.end()) return false;
            cur = it->second;
            if (cur == target) return true;
        }
        return false;
    };
    std::map<std::string, const Finding*> by_id;
    for (const auto& f : all) by_id[f.id] = &f;

    std::set<std::pair<std::string, std::string>> keys;
    for (std::size_t i = 0; i < all.size(); ++i) {
        for (std::size_t j = i + 1; j < all.size(); ++j) {
            const Finding& a = all[i];
            const Finding& b = all[j];
            if (a.topic != b.topic) continue;
            if (ref_negative(a) == ref_negative(b)) continue;
            if (reaches(a.id, b.id) || reaches(b.id, a.id)) continue;
            const auto ta = ref_tokens(a.text);
            const auto tb = ref_tokens(b.text);
            std::size_t inter = 0;
            for (const auto& t : ta) inter += tb.count(t) != 0 ? 1 : 0;
            const std::size_t uni = ta.size() + tb.size() - inter;
            const double ov =
                uni == 0 ? 0.0 : static_cast<double>(inter) / static_cast<double>(uni);
            if (ov < 0.5) continue;
            keys.emplace(a.id < b.id ? std::make_pair(a.id, b.id)
                                    : std::make_pair(b.id, a.id));
        }
    }

    std::vector<std::pair<Finding, Finding>> oriented;
    for (const auto& key : keys) {
        const Finding& a = *by_id.at(key.first);
        const Finding& b = *by_id.at(key.second);
        const bool a_first =
            a.created_ns != b.created_ns ? a.created_ns < b.created_ns : a.id < b.id;
        if (a_first) {
            oriented.emplace_back(a, b);
        } else {
            oriented.emplace_back(b, a);
        }
    }
    std::sort(oriented.begin(), oriented.end(), [](const auto& x, const auto& y) {
        if (x.first.topic != y.first.topic) return x.first.topic < y.first.topic;
        if (x.first.id != y.first.id) return x.first.id < y.first.id;
        return x.second.id < y.second.id;
    });
    std::vector<std::pair<std::string, std::string>> out;
    out.reserve(oriented.size());
    for (const auto& p : oriented) out.emplace_back(p.first.id, p.second.id);
    return out;
}

void check_conflicts_match(SessionBus& bus, const std::string& label) {
    std::string err;
    const std::vector<Finding> rows = bus.inbox("__oracle__", err);
    CHECK(err.empty());
    const auto expected = naive_conflicts(rows);
    const auto pairs = bus.conflicts();
    std::vector<std::pair<std::string, std::string>> actual;
    actual.reserve(pairs.size());
    for (const auto& p : pairs) {
        CHECK(p.first.topic == p.second.topic);
        const bool ordered = p.first.created_ns != p.second.created_ns
                                 ? p.first.created_ns < p.second.created_ns
                                 : p.first.id < p.second.id;
        CHECK(ordered);
        actual.emplace_back(p.first.id, p.second.id);
    }
    CHECK(actual == expected);
    std::cout << "  " << label << ": findings=" << rows.size()
              << " conflicts=" << actual.size() << " (naive reference agrees)\n";
}

uint64_t fixture_rand(uint64_t& state) {
    state += 0x9E3779B97F4A7C15ull;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

void conflicts_differential() {
    std::cout << "\nconflicts differential: bucketed filter vs naive all-pairs\n";
    const std::string path = kScratch + "/bus_conflict_diff.db";
    cleanup(path);
    SessionBus bus;
    std::string err;
    CHECK(bus.open(path, err));

    uint64_t t = 100;
    const auto pub = [&](const std::string& topic, const std::string& text, FindingKind kind,
                         const std::string& supersedes = "") {
        Finding f;
        f.session = "fixture";
        f.project = "p";
        f.topic = topic;
        f.text = text;
        f.kind = kind;
        f.created_ns = ++t;
        f.supersedes = supersedes;
        const std::string id = bus.publish(f, err);
        CHECK(!id.empty());
        return id;
    };

    /* Many near-duplicate keys, alternating polarity: every cross-polarity
     * pair overlaps at 7/8 and must be reported. */
    for (int i = 0; i < 24; ++i) {
        pub("t-near", "shared alpha beta gamma delta epsilon zeta v" + std::to_string(i),
            i % 2 == 0 ? FindingKind::Discovery : FindingKind::Failure);
    }

    /* A supersede chain (A <- B <- C) plus an unresolved branch D. */
    const std::string chain_a =
        pub("t-chain", "chain service is safe under load", FindingKind::Discovery);
    const std::string chain_b =
        pub("t-chain", "chain service is not safe under load", FindingKind::Failure, chain_a);
    pub("t-chain", "chain service is safe under load", FindingKind::Correction, chain_b);
    pub("t-chain", "chain service is unsafe under load", FindingKind::Failure);

    /* A true contradiction pair. */
    pub("t-true", "the widget scheduler is stable under load", FindingKind::Discovery);
    pub("t-true", "the widget scheduler is not stable under load", FindingKind::Discovery);

    /* Jaccard boundary: exactly 0.5 conflicts, just below does not. */
    pub("t-boundary", "p q r s t", FindingKind::Discovery);
    pub("t-boundary", "p q r s u v w", FindingKind::Failure);      /* 4/8 = 0.5 -> pair */
    pub("t-boundary", "p q r s u v w x", FindingKind::Failure);    /* 4/9 vs first -> no */
    pub("t-boundary", "m n o p q", FindingKind::Discovery);
    pub("t-boundary", "m n r s t u", FindingKind::Failure);        /* 2/8 -> no */

    /* Empty token set and a single-row topic: neither can pair. */
    pub("t-empty", "!!! ???", FindingKind::Discovery);
    pub("t-empty", "!!! ??? ...", FindingKind::Failure);
    pub("t-single", "only one finding here", FindingKind::Discovery);

    /* Randomised near-duplicate stress across several topics. */
    uint64_t rng = 0xB05ull;
    static const char* const vocab[] = {"alpha", "beta",  "gamma", "delta", "epsilon",
                                       "zeta",  "theta", "iota",  "kappa", "lambda"};
    for (int i = 0; i < 240; ++i) {
        std::string text;
        const int n = 3 + static_cast<int>(fixture_rand(rng) % 5);
        for (int j = 0; j < n; ++j) {
            if (!text.empty()) text += ' ';
            text += vocab[fixture_rand(rng) % 10];
        }
        text += " r" + std::to_string(i % 7);
        pub("t-rand" + std::to_string(i % 4), text,
            i % 3 == 0 ? FindingKind::Failure : FindingKind::Discovery);
    }

    check_conflicts_match(bus, "adversarial fixture");

    /* The same ledger after a correction: ancestry is honoured and no row is
     * deleted (the naive reference recomputes the exact expected set). */
    const std::size_t count_before = bus.count();
    const auto rows = bus.subscribe("t-true", 0, static_cast<std::size_t>(-1));
    CHECK(rows.size() == 2);
    if (rows.size() == 2) {
        pub("t-true", "correction: the widget scheduler is stable under measured load",
            FindingKind::Correction, rows[1].id);
        CHECK(bus.count() == count_before + 1);
        check_conflicts_match(bus, "after correction");
    }

    bus.close();
    cleanup(path);
}

/* ---------------------------------------------------------------------------
 * Absorption: exactly once, and a failed absorb leaves nothing behind.
 * ------------------------------------------------------------------------- */

void exec_on_db(const std::string& path, const std::string& sql, bool expect_ok = true) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* db = nullptr;
    CHECK(api.open_v2(path.c_str(), &db,
                      SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                      nullptr) == SQLITE_OK);
    char* msg = nullptr;
    const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &msg);
    if (rc != SQLITE_OK) std::cerr << "  sql error: " << (msg ? msg : api.errmsg(db)) << "\n";
    if (msg) api.free(msg);
    CHECK((rc == SQLITE_OK) == expect_ok);
    api.close_v2(db);
}

void absorb_atomicity() {
    using cyber::umem::SolvedUnit;
    using cyber::umem::UnitState;
    using cyber::umem::UniversalMemory;
    std::cout << "\nabsorb atomicity: exactly-once + rollback on failure\n";
    const std::string bus_path = kScratch + "/bus_atomic.db";
    const std::string umem_path = kScratch + "/bus_atomic_umem.db";
    cleanup(bus_path);
    cleanup(umem_path);
    SessionBus bus;
    UniversalMemory memory;
    std::string err;
    CHECK(bus.open(bus_path, err));
    CHECK(memory.open(umem_path, err));

    std::vector<std::string> ids;
    for (int i = 0; i < 5; ++i) {
        Finding f;
        f.session = "s";
        f.project = "p";
        f.topic = "absorb";
        f.text = "finding number " + std::to_string(i) + " unique" + std::to_string(i);
        f.kind = FindingKind::Discovery;
        f.created_ns = static_cast<uint64_t>(1000 + i);
        ids.push_back(bus.publish(f, err));
        CHECK(!ids.back().empty());
    }

    /* 1. A failure while writing the ledger mark must undo the units already
     *    remembered earlier in the same call. */
    exec_on_db(bus_path,
               "CREATE TRIGGER fail_absorb BEFORE INSERT ON bus_absorbed"
               " WHEN NEW.finding_id = '" + ids[2] + "'"
               " BEGIN SELECT RAISE(ABORT, 'injected absorb failure'); END;");
    std::string fail_err;
    CHECK(!bus.absorb_into(memory, "p", fail_err));
    CHECK(!fail_err.empty());
    std::cout << "  injected mark failure: \"" << fail_err << "\"\n";
    CHECK(memory.count(UnitState::Count) == 0);
    for (const auto& id : ids) CHECK(!bus.is_absorbed(id));
    exec_on_db(bus_path, "DROP TRIGGER fail_absorb;");

    /* 2. A failure inside the memory write itself must undo the earlier ones. */
    exec_on_db(umem_path,
               "CREATE TRIGGER fail_umem BEFORE INSERT ON solved_units"
               " WHEN NEW.problem LIKE '%finding number 3 %'"
               " BEGIN SELECT RAISE(ABORT, 'injected umem failure'); END;");
    CHECK(!bus.absorb_into(memory, "p", fail_err));
    CHECK(memory.count(UnitState::Count) == 0);
    for (const auto& id : ids) CHECK(!bus.is_absorbed(id));
    exec_on_db(umem_path, "DROP TRIGGER fail_umem;");

    /* 3. Content-hash dedupe: a unit already present is not duplicated. */
    {
        SolvedUnit pre;
        pre.project = "p";
        pre.problem = "absorb: finding number 0 unique0";
        pre.approach = "finding number 0 unique0";
        CHECK(!memory.remember(pre, err).empty());
        CHECK(memory.count(UnitState::Count) == 1);
    }
    CHECK(bus.absorb_into(memory, "p", err));
    CHECK(memory.count(UnitState::Count) == 5); /* 4 new + 1 deduped */
    for (const auto& id : ids) CHECK(bus.is_absorbed(id));

    /* 4. Re-running absorbs nothing: exactly once. */
    CHECK(bus.absorb_into(memory, "p", err));
    CHECK(memory.count(UnitState::Count) == 5);

    bus.close();
    memory.close();
    cleanup(bus_path);
    cleanup(umem_path);
}

void print_conflicts(const std::vector<std::pair<Finding, Finding>>& pairs) {
    std::cout << "\nconflicts (same topic, contradictory text - surfaced, never merged)\n";
    std::cout << "topic           earlier       later         earlier text | later text\n";
    for (const auto& [a, b] : pairs) {
        std::cout << a.topic;
        for (std::size_t i = a.topic.size(); i < 16; ++i) std::cout << ' ';
        std::cout << short_id(a.id) << "  " << short_id(b.id) << "  " << a.text << " | "
                  << b.text << "\n";
    }
    if (pairs.empty()) std::cout << "(none)\n";
}

} // namespace

int main() {
    using cyber::umem::UnitState;
    using cyber::umem::UniversalMemory;

    const std::string bus_path = kScratch + "/bus_test.db";
    const std::string umem_path = kScratch + "/bus_test_umem.db";
    const std::size_t kAll = static_cast<std::size_t>(-1);
    cleanup(bus_path);
    cleanup(umem_path);

    SessionBus bus;
    std::string err;
    CHECK(bus.open(bus_path, err));

    /* ------------------------------------------------------------------ */
    /* A: publish from session A, dedupe identical content.                 */
    /* ------------------------------------------------------------------ */
    const Finding f1 = make("A", "proj-a", "cache",
                            "cache invalidation is safe under concurrent writers",
                            FindingKind::Discovery, 1000, "bench: 12us p99",
                            {"cache", "concurrency"});
    const std::string id1 = bus.publish(f1, err);
    CHECK(!id1.empty());
    CHECK(bus.count() == 1);

    /* Identical content from another session dedupes to one row. */
    Finding f1_copy = f1;
    f1_copy.session = "C";
    f1_copy.created_ns = 9999;
    const std::string id1_copy = bus.publish(f1_copy, err);
    CHECK(id1_copy == id1);
    CHECK(bus.count() == 1);

    const Finding f2 = make("A", "proj-a", "sqlite", "WAL mode allows concurrent readers",
                            FindingKind::Decision, 2000);
    const Finding f3 = make("A", "proj-a", "cache",
                            "cache invalidation is not safe under concurrent writers",
                            FindingKind::Discovery, 1500);
    const Finding f4 = make("A", "", "wal", "checkpoint truncates the WAL",
                            FindingKind::Discovery, 3000);
    const std::string id2 = bus.publish(f2, err);
    const std::string id3 = bus.publish(f3, err);
    const std::string id4 = bus.publish(f4, err);
    CHECK(!id2.empty() && !id3.empty() && !id4.empty());
    CHECK(bus.count() == 4);

    /* ------------------------------------------------------------------ */
    /* B: inbox is per session: B sees A's findings, A sees none of them.   */
    /* ------------------------------------------------------------------ */
    const auto inbox_b0 = bus.inbox("B", err);
    print_inbox(inbox_b0, "B", bus.cursor("B"));
    CHECK(inbox_b0.size() == 4);
    CHECK(bus.inbox("A", err).empty());
    CHECK(find_by_id(inbox_b0, id1) != nullptr);
    CHECK(find_by_id(inbox_b0, id4) != nullptr);

    /* Newest first, deterministic. */
    CHECK(inbox_b0[0].id == id4); /* 3000 */
    CHECK(inbox_b0[1].id == id2); /* 2000 */
    CHECK(inbox_b0[2].id == id3); /* 1500 */
    CHECK(inbox_b0[3].id == id1); /* 1000 */
    const auto inbox_b0_again = bus.inbox("B", err);
    CHECK(inbox_b0_again.size() == inbox_b0.size());
    for (std::size_t i = 0; i < inbox_b0.size(); ++i) CHECK(inbox_b0[i].id == inbox_b0_again[i].id);

    /* ------------------------------------------------------------------ */
    /* C: cursor advances; nothing is resent.                               */
    /* ------------------------------------------------------------------ */
    CHECK(bus.advance_cursor("B", 3000));
    CHECK(bus.cursor("B") == 3000);
    CHECK(bus.inbox("B", err).empty());

    /* Cursors never move backwards. */
    CHECK(bus.advance_cursor("B", 1500));
    CHECK(bus.cursor("B") == 3000);

    /* New finding after the cursor is delivered; the boundary is strict. */
    const Finding f5 = make("B", "proj-b", "cache",
                            "cache invalidation can be unsafe: guard shared maps with a mutex",
                            FindingKind::Correction, 4000, "tsan: race on map", {"cache"},
                            id1);
    const std::string id5 = bus.publish(f5, err);
    CHECK(!id5.empty());
    CHECK(bus.inbox("B", err).empty()); /* published by B itself */
    const auto inbox_a = bus.inbox("A", err);
    CHECK(inbox_a.size() == 1);
    CHECK(inbox_a[0].id == id5);
    CHECK(bus.inbox("B", err).empty()); /* cursor still 3000, B's own finding skipped */

    /* ------------------------------------------------------------------ */
    /* D: supersede chain is append-only, never an edit.                    */
    /* ------------------------------------------------------------------ */
    const auto cache_rows = bus.subscribe("cache", 0, kAll);
    const Finding* original = find_by_id(cache_rows, id1);
    const Finding* correction = find_by_id(cache_rows, id5);
    CHECK(original != nullptr && correction != nullptr);
    if (original && correction) {
        CHECK(original->text == f1.text);
        CHECK(original->supersedes.empty());
        CHECK(correction->supersedes == id1);
        CHECK(correction->kind == FindingKind::Correction);
    }
    /* Superseding a missing finding is rejected. */
    CHECK(bus.publish(make("A", "proj-a", "cache", "phantom correction",
                           FindingKind::Correction, 5000, "", {}, "no-such-id"),
                      err)
              .empty());
    CHECK(!err.empty());

    /* ------------------------------------------------------------------ */
    /* E: conflicts are surfaced for the cache topic.                       */
    /* ------------------------------------------------------------------ */
    const auto pairs = bus.conflicts();
    print_conflicts(pairs);
    CHECK(pairs.size() == 1);
    if (pairs.size() == 1) {
        CHECK(pairs[0].first.id == id1);  /* earlier: safe */
        CHECK(pairs[0].second.id == id3); /* later: not safe */
        CHECK(pairs[0].first.created_ns <= pairs[0].second.created_ns);
    }
    /* Conflicting findings both survive: nothing was merged or deleted. */
    CHECK(bus.count() == 5);

    /* ------------------------------------------------------------------ */
    /* F: absorb into universal memory, exactly once.                       */
    /* ------------------------------------------------------------------ */
    UniversalMemory memory;
    CHECK(memory.open(umem_path, err));
    CHECK(bus.absorb_into(memory, "proj-default", err));
    CHECK(memory.count(UnitState::Count) == 5);
    CHECK(bus.is_absorbed(id1));
    CHECK(bus.is_absorbed(id5));
    CHECK(!bus.is_absorbed("no-such-id"));

    const auto per_project = memory.per_project();
    CHECK(per_project.at("proj-a") == 3);   /* f1, f2, f3 */
    CHECK(per_project.at("proj-b") == 1);   /* f5 */
    CHECK(per_project.at("proj-default") == 1); /* f4 had no project */

    bool saw_source_session = false;
    for (const auto& unit : memory.recall("", 100)) {
        if (unit.problem.find(f1.text) != std::string::npos) {
            saw_source_session = unit.evidence.find("session:A") != std::string::npos;
            CHECK(unit.state == UnitState::Candidate);
        }
    }
    CHECK(saw_source_session);

    /* Second run absorbs nothing: counts and absorption are unchanged. */
    CHECK(bus.absorb_into(memory, "proj-default", err));
    CHECK(memory.count(UnitState::Count) == 5);

    /* ------------------------------------------------------------------ */
    /* G: persistence across reopen + deterministic tie ordering.           */
    /* ------------------------------------------------------------------ */
    const Finding tie_a = make("D", "proj-d", "tie", "alpha tie finding",
                               FindingKind::Question, 6000);
    const Finding tie_b = make("D", "proj-d", "tie", "beta tie finding",
                               FindingKind::Question, 6000);
    const std::string tie_a_id = bus.publish(tie_a, err);
    const std::string tie_b_id = bus.publish(tie_b, err);
    CHECK(!tie_a_id.empty() && !tie_b_id.empty());
    const auto tie_rows = bus.subscribe("tie", 0, kAll);
    CHECK(tie_rows.size() == 2);
    if (tie_rows.size() == 2) {
        CHECK(tie_rows[0].id < tie_rows[1].id); /* same created_ns -> id ascending */
    }

    bus.close();
    CHECK(!bus.is_open());
    CHECK(bus.open(bus_path, err));
    CHECK(bus.count() == 7);
    CHECK(bus.cursor("B") == 3000);
    CHECK(bus.conflicts().size() == 1);
    const auto tie_rows_reopened = bus.subscribe("tie", 0, kAll);
    CHECK(tie_rows_reopened.size() == 2);
    if (tie_rows_reopened.size() == 2 && tie_rows.size() == 2) {
        CHECK(tie_rows_reopened[0].id == tie_rows[0].id);
        CHECK(tie_rows_reopened[1].id == tie_rows[1].id);
    }
    CHECK(bus.is_absorbed(id1));

    memory.close();
    CHECK(memory.open(umem_path, err));
    CHECK(memory.count(UnitState::Count) == 5);

    /* k == 0 returns no rows (umem convention). */
    CHECK(bus.subscribe("cache", 0, 0).empty());

    /* ------------------------------------------------------------------ */
    /* H: BusSink - the production caller of publish().                     */
    /* ------------------------------------------------------------------ */
    {
        const std::string sink_path = kScratch + "/bus_sink_test.db";
        cleanup(sink_path);
        SessionBus sink_bus;
        CHECK(sink_bus.open(sink_path, err));
        cyber::bus::BusSink sink(sink_bus);
        CHECK(sink.is_ready());

        cyber::umem::CycleRecord sealed;
        sealed.session     = "conductor";
        sealed.project     = "proj-a";
        sealed.target      = "src/core/core.cpp";
        sealed.sealed      = true;
        sealed.receipt_sha = std::string(64, 'a');
        const std::string sealed_id = sink.record_cycle(sealed, err);
        CHECK(!sealed_id.empty());
        CHECK(sink_bus.count() == 1);

        /* A sealed cycle is a Discovery finding. */
        {
            const auto rows = sink.survey("proj-a", 0, kAll);
            const Finding* f = find_by_id(rows, sealed_id);
            CHECK(f != nullptr);
            if (f) {
                CHECK(f->kind == FindingKind::Discovery);
                CHECK(f->evidence.find(std::string(64, 'a')) != std::string::npos);
            }
        }

        /* Re-running the same cycle dedupes: same id, no new row. */
        CHECK(sink.record_cycle(sealed, err) == sealed_id);
        CHECK(sink_bus.count() == 1);

        /* A refused cycle is a Failure carrying its reason. */
        cyber::umem::CycleRecord refused = sealed;
        refused.sealed = false;
        refused.receipt_sha.clear();
        refused.reason = "fortress denied mutation";
        const std::string refused_id = sink.record_cycle(refused, err);
        CHECK(!refused_id.empty());
        CHECK(refused_id != sealed_id);
        {
            const auto rows = sink.survey("proj-a", 0, kAll);
            const Finding* f = find_by_id(rows, refused_id);
            CHECK(f != nullptr);
            if (f) {
                CHECK(f->kind == FindingKind::Failure);
                CHECK(f->text.find("fortress denied mutation") != std::string::npos);
            }
        }

        /* A research artifact is published on its question topic. */
        cyber::umem::ResearchRecord artifact;
        artifact.session       = "conductor";
        artifact.project       = "proj-a";
        artifact.question_id   = "RQ-1";
        artifact.hypothesis_id = "h1";
        artifact.method        = "prototype:energy-cap";
        artifact.result        = "ok;primary=2.0";
        artifact.verdict       = "SUPPORTED";
        artifact.sha256        = std::string(64, 'b');
        const std::string art_id = sink.record_artifact(artifact, err);
        CHECK(!art_id.empty());
        {
            const auto rows = sink.survey("research:RQ-1", 0, kAll);
            const Finding* f = find_by_id(rows, art_id);
            CHECK(f != nullptr);
            if (f) CHECK(f->kind == FindingKind::Discovery);
        }

        /* A correction supersedes; the original row is never edited. */
        artifact.result  = "corrected: primary=2.0 is a control artifact";
        artifact.verdict = "REFUTED";
        const std::string correction_id = sink.record_correction(artifact, art_id, err);
        CHECK(!correction_id.empty());
        CHECK(correction_id != art_id);
        {
            const auto rows = sink.survey("research:RQ-1", 0, kAll);
            const Finding* original = find_by_id(rows, art_id);
            const Finding* correction = find_by_id(rows, correction_id);
            CHECK(original != nullptr && correction != nullptr);
            if (original && correction) {
                CHECK(original->text == "h1: ok;primary=2.0"); /* unchanged */
                CHECK(original->supersedes.empty());
                CHECK(correction->kind == FindingKind::Correction);
                CHECK(correction->supersedes == art_id);
            }
        }
        /* Correcting a missing finding is refused by publish(). */
        CHECK(sink.record_correction(artifact, "no-such-id", err).empty());
        CHECK(!err.empty());

        sink_bus.close();
        cleanup(sink_path);
    }

    /* ------------------------------------------------------------------ */
    /* I: conflicts differential and absorption atomicity                   */
    /* ------------------------------------------------------------------ */
    conflicts_differential();
    absorb_atomicity();

    bus.close();
    memory.close();

    if (g_fail != 0) {
        std::cerr << g_fail << " check(s) failed\n";
        return 1;
    }
    std::cout << "\nall session bus checks passed\n";
    return 0;
}
