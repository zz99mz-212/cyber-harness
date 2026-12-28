#include "cyber/context_epoch.hpp"

#include "cyber/sqlite_dyn.hpp"

#include "scratch_root.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

test_support::ScratchRoot g_scratch;

int g_fail = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";    \
            ++g_fail;                                                   \
        }                                                               \
    } while (0)

void cleanup(const std::string& path) {
    std::remove(path.c_str());
    std::remove((path + "-wal").c_str());
    std::remove((path + "-shm").c_str());
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

void raw_exec(const std::string& path, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* db = nullptr;
    if (api.open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK || !db) {
        std::cerr << "raw open failed\n";
        std::exit(2);
    }
    char* msg = nullptr;
    if (api.exec(db, sql.c_str(), nullptr, nullptr, &msg) != SQLITE_OK) {
        std::cerr << "raw exec failed: " << (msg ? msg : "?") << "\n";
        if (msg) api.free(msg);
        api.close_v2(db);
        std::exit(2);
    }
    if (msg) api.free(msg);
    api.close_v2(db);
}

std::string short_sha(const std::string& s) {
    return s.size() > 12 ? s.substr(0, 12) : s;
}

/* A second, persistent SQLite connection used to simulate an uncommitted
 * writer (a crash between BEGIN and COMMIT). */
struct RawDb {
    sqlite3* db = nullptr;

    explicit RawDb(const std::string& path) {
        const auto& api = cyber::sqlite::Api::get();
        if (api.open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK || !db) {
            std::cerr << "raw open failed\n";
            std::exit(2);
        }
    }
    ~RawDb() {
        if (db) cyber::sqlite::Api::get().close_v2(db);
    }
    RawDb(const RawDb&) = delete;
    RawDb& operator=(const RawDb&) = delete;

    bool exec(const std::string& sql) {
        const auto& api = cyber::sqlite::Api::get();
        char* msg = nullptr;
        if (api.exec(db, sql.c_str(), nullptr, nullptr, &msg) != SQLITE_OK) {
            std::cerr << "raw exec failed: " << (msg ? msg : "?") << "\n";
            if (msg) api.free(msg);
            return false;
        }
        if (msg) api.free(msg);
        return true;
    }
};

/* Current resident set size in KiB (bounded-memory evidence). */
long rss_kb() {
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            return std::stol(line.substr(6));
        }
    }
    return -1;
}

void print_table(cyber::epoch::ContextEpochStore& store) {
    std::cout << "\nepoch chain table\n";
    std::cout << "epoch parent baseline     snapshot     chain        pinned messages\n";
    for (uint64_t e : store.epoch_numbers()) {
        cyber::epoch::EpochRecord r;
        std::string err;
        if (!store.get(e, r, err)) {
            std::cout << e << " <unreadable: " << err << ">\n";
            continue;
        }
        std::string msgs;
        for (std::size_t i = 0; i < r.system_messages.size(); ++i) {
            if (i) msgs += ",";
            msgs += r.system_messages[i];
        }
        std::cout << r.epoch << "     " << r.parent << "      " << short_sha(r.baseline_sha256)
                  << " " << short_sha(r.snapshot_sha256) << " " << short_sha(r.chain_sha256)
                  << " " << (r.pinned ? "1" : "0") << "      [" << msgs << "]\n";
    }
}

} // namespace

int main() {
    using cyber::epoch::ContextEpochStore;
    using cyber::epoch::EpochRecord;

    /* ------------------------------------------------------------------ */
    /* A: append a chain, reconstruct, diff, determinism, pin+compaction.   */
    /* ------------------------------------------------------------------ */
    {
        const std::string path = (g_scratch / "epoch_a.db").string();
        cleanup(path);
        ContextEpochStore store;
        std::string err;
        CHECK(store.open(path, err));
        CHECK(store.is_open());

        CHECK(store.append(0, "base1", "snap1", {"sys A", "sys B"}, "root", err) == 1);
        CHECK(store.append(1, "base1", "snap2", {"sys A", "sys B", "sys C"}, "turn 2", err) == 2);
        CHECK(store.append(2, "base2", "snap3", {"sys A", "sys B", "sys C", "sys D"}, "turn 3",
                           err) == 3);
        CHECK(store.head() == 3);
        CHECK(store.count() == 3);

        /* Reconstruct is exact and ordered. */
        std::vector<std::string> out;
        CHECK(store.reconstruct(1, &out, err));
        CHECK(out == (std::vector<std::string>{"base1", "snap1", "sys A", "sys B"}));
        CHECK(store.reconstruct(2, &out, err));
        CHECK(out == (std::vector<std::string>{"base1", "snap2", "sys A", "sys B", "sys C"}));
        CHECK(store.reconstruct(3, &out, err));
        CHECK(out ==
              (std::vector<std::string>{"base2", "snap3", "sys A", "sys B", "sys C", "sys D"}));

        /* Diff between two epochs. */
        std::vector<std::string> d;
        CHECK(store.diff(1, 3, &d));
        CHECK(!d.empty());
        bool has_baseline = false;
        bool has_snapshot = false;
        bool has_added = false;
        for (const auto& line : d) {
            if (contains(line, "baseline")) has_baseline = true;
            if (contains(line, "snapshot")) has_snapshot = true;
            if (contains(line, "message +sys D")) has_added = true;
        }
        CHECK(has_baseline);
        CHECK(has_snapshot);
        CHECK(has_added);

        /* Determinism: same reconstruction twice, and across a reopen. */
        std::vector<std::string> first;
        std::vector<std::string> second;
        CHECK(store.reconstruct(3, &first, err));
        CHECK(store.reconstruct(3, &second, err));
        CHECK(first == second);

        print_table(store);

        /* Pin epoch 1, keep only the last 1: pinned epoch 1 must survive. */
        CHECK(store.pin(1));
        EpochRecord pinned;
        CHECK(store.get(1, pinned, err));
        CHECK(pinned.pinned);
        const std::size_t removed = store.compact(1);
        std::cout << "\ncompact(keep_last=1) removed " << removed << " rows; remaining "
                  << store.count() << "\n";
        CHECK(removed == 1);
        CHECK(store.count() == 2);
        CHECK(store.head() == 3);
        CHECK(!store.get(2, pinned, err)); /* epoch 2 dropped */
        CHECK(store.get(1, pinned, err));  /* pinned survived */
        CHECK(pinned.pinned);

        /* unpin is the inverse and is observable. */
        CHECK(store.unpin(1));
        CHECK(store.get(1, pinned, err));
        CHECK(!pinned.pinned);
        CHECK(store.pin(1));

        std::string why;
        CHECK(store.verify(&why));
        if (!why.empty()) std::cout << "verify why: " << why << "\n";

        /* Reconstruct after compaction still exact. */
        CHECK(store.reconstruct(1, &out, err));
        CHECK(out == (std::vector<std::string>{"base1", "snap1", "sys A", "sys B"}));

        /* Reopen: reconstruction is stable across a process/session restart. */
        store.close();
        CHECK(!store.is_open());
        CHECK(store.open(path, err));
        std::vector<std::string> after;
        CHECK(store.reconstruct(3, &after, err));
        CHECK(after == first);
        CHECK(store.verify(&why));
    }

    /* ------------------------------------------------------------------ */
    /* B: tampered row is detected at the first bad epoch.                  */
    /* ------------------------------------------------------------------ */
    {
        const std::string path = (g_scratch / "epoch_b.db").string();
        cleanup(path);
        ContextEpochStore store;
        std::string err;
        CHECK(store.open(path, err));
        CHECK(store.append(0, "base1", "snap1", {"m1"}, "n1", err) == 1);
        CHECK(store.append(1, "base1", "snap2", {"m1", "m2"}, "n2", err) == 2);
        CHECK(store.append(2, "base1", "snap3", {"m1", "m2", "m3"}, "n3", err) == 3);
        std::string why;
        CHECK(store.verify(&why));

        raw_exec(path, "UPDATE epochs SET notes = 'tampered' WHERE epoch = 2");
        const bool ok = store.verify(&why);
        std::cout << "\ntamper result: verify=" << (ok ? "GREEN" : "RED") << " why=\"" << why
                  << "\"\n";
        CHECK(!ok);
        CHECK(contains(why, "epoch 2"));
    }

    /* ------------------------------------------------------------------ */
    /* C: broken parent continuity (deleted middle row) is RED.            */
    /* ------------------------------------------------------------------ */
    {
        const std::string path = (g_scratch / "epoch_c.db").string();
        cleanup(path);
        ContextEpochStore store;
        std::string err;
        CHECK(store.open(path, err));
        CHECK(store.append(0, "b", "s1", {"m1"}, "", err) == 1);
        CHECK(store.append(1, "b", "s2", {"m1", "m2"}, "", err) == 2);
        CHECK(store.append(2, "b", "s3", {"m1", "m2", "m3"}, "", err) == 3);
        std::string why;
        CHECK(store.verify(&why));

        raw_exec(path, "DELETE FROM epochs WHERE epoch = 2");
        const bool ok = store.verify(&why);
        std::cout << "continuity result: verify=" << (ok ? "GREEN" : "RED") << " why=\"" << why
                  << "\"\n";
        CHECK(!ok);
        CHECK(contains(why, "epoch 3"));
    }

    /* ------------------------------------------------------------------ */
    /* D: bounded retention with no pins keeps exactly keep_last.          */
    /* ------------------------------------------------------------------ */
    {
        const std::string path = (g_scratch / "epoch_d.db").string();
        cleanup(path);
        ContextEpochStore store;
        std::string err;
        CHECK(store.open(path, err));
        for (uint64_t i = 0; i < 10; ++i) {
            CHECK(store.append(i, "b", "s" + std::to_string(i), {"m" + std::to_string(i)},
                               "n" + std::to_string(i), err) == i + 1);
        }
        CHECK(store.count() == 10);
        const std::size_t removed = store.compact(3);
        CHECK(removed == 7);
        CHECK(store.count() == 3);
        CHECK(store.head() == 10);
        const std::vector<uint64_t> remaining = store.epoch_numbers();
        CHECK(remaining == (std::vector<uint64_t>{8, 9, 10}));
        std::string why;
        CHECK(store.verify(&why));
        std::cout << "bounded retention: removed=" << removed << " remaining=" << store.count()
                  << " head=" << store.head() << " verify=" << (why.empty() ? "GREEN" : why)
                  << "\n";
    }

    /* ------------------------------------------------------------------ */
    /* E: monotonicity - a durable epoch survives reopen; a lower value is  */
    /*    rebased to max(local, durable) with a logged reason, never a      */
    /*    regression.                                                       */
    /* ------------------------------------------------------------------ */
    {
        using cyber::epoch::CrystalEpoch;
        const std::string path = (g_scratch / "epoch_e.db").string();
        cleanup(path);
        {
            ContextEpochStore store;
            std::string err;
            CHECK(store.open(path, err));
            CrystalEpoch ce;
            CHECK(store.advance_epoch(7, 3, 1000, ce, err));
            CHECK(!ce.rebased);
            CHECK(ce.turn == 7 && ce.cycle == 3);
            CHECK(store.crystal_row_count() == 1);
            CHECK(store.rebase_log_count() == 0);
        }
        {
            /* Fresh instance, same SQLite DB: the durable value is preserved. */
            ContextEpochStore fresh;
            std::string err;
            CHECK(fresh.open(path, err));
            CrystalEpoch ce;
            CHECK(fresh.crystal_epoch(ce, err));
            CHECK(ce.turn == 7 && ce.cycle == 3);

            /* A lower epoch is refused as a regression: rebased + logged. */
            CHECK(fresh.advance_epoch(2, 1, 900, ce, err));
            CHECK(ce.rebased);
            CHECK(ce.turn == 7 && ce.cycle == 3);
            CHECK(ce.rebase_count == 1);
            CHECK(contains(ce.reason, "CrystalRebase"));
            CHECK(fresh.rebase_log_count() == 1);
            CHECK(fresh.crystal_row_count() == 1);
            CrystalEpoch durable;
            CHECK(fresh.crystal_epoch(durable, err));
            CHECK(durable.turn == 7 && durable.cycle == 3);

            /* An equal epoch is idempotent (no new rebase record). */
            CHECK(fresh.advance_epoch(7, 3, 901, ce, err));
            CHECK(!ce.rebased);
            CHECK(fresh.rebase_log_count() == 1);

            /* A genuinely higher epoch advances. */
            CHECK(fresh.advance_epoch(8, 0, 902, ce, err));
            CHECK(!ce.rebased && ce.turn == 8 && ce.cycle == 0);
        }
        {
            ContextEpochStore again;
            std::string err;
            CHECK(again.open(path, err));
            CrystalEpoch ce;
            CHECK(again.crystal_epoch(ce, err));
            CHECK(ce.turn == 8 && ce.cycle == 0);
            std::cout << "monotone epoch: durable=" << ce.turn << "/" << ce.cycle
                      << " rebases=" << ce.rebase_count << "\n";
        }
    }

    /* ------------------------------------------------------------------ */
    /* F: clock rewind - injecting a lower timestamp AND epoch logs exactly */
    /*    one rebase record; the durable epoch stays at the prior maximum.  */
    /* ------------------------------------------------------------------ */
    {
        using cyber::epoch::CrystalEpoch;
        using cyber::epoch::CrystalRebase;
        const std::string path = (g_scratch / "epoch_f.db").string();
        cleanup(path);
        ContextEpochStore store;
        std::string err;
        CHECK(store.open(path, err));
        CrystalEpoch ce;
        CHECK(store.advance_epoch(8, 0, 100000, ce, err));
        const std::size_t before = store.rebase_log_count();

        /* Rewound wall clock (42 << 100000) and a lower epoch pair. */
        CHECK(store.advance_epoch(3, 2, 42, ce, err));
        CHECK(ce.rebased);
        CHECK(ce.turn == 8 && ce.cycle == 0);
        CHECK(store.rebase_log_count() == before + 1); /* exactly one */

        CrystalRebase rb;
        CHECK(store.rebase_log_at(before, rb));
        CHECK(rb.local_turn == 3 && rb.local_cycle == 2);
        CHECK(rb.durable_turn == 8 && rb.durable_cycle == 0);
        CHECK(rb.reason.rfind("CrystalRebase:", 0) == 0);
        CHECK(rb.sha256.size() == 64);
        CHECK(rb.at_ns == 42); /* recorded, but it did not order the epoch */

        CrystalEpoch durable;
        CHECK(store.crystal_epoch(durable, err));
        CHECK(durable.turn == 8 && durable.cycle == 0);
        std::cout << "clock rewind: local=3/2@42ns -> durable=" << durable.turn << "/"
                  << durable.cycle << " rebase_records=" << store.rebase_log_count() << "\n";
    }

    /* ------------------------------------------------------------------ */
    /* G: crash safety - an uncommitted writer (BEGIN without COMMIT) does  */
    /*    not move the durable epoch; after it is abandoned and the store   */
    /*    reopens, the last committed epoch is intact.                      */
    /* ------------------------------------------------------------------ */
    {
        using cyber::epoch::CrystalEpoch;
        const std::string path = (g_scratch / "epoch_g.db").string();
        cleanup(path);
        ContextEpochStore store;
        std::string err;
        CHECK(store.open(path, err));
        CrystalEpoch ce;
        CHECK(store.advance_epoch(5, 5, 500, ce, err));
        CHECK(ce.turn == 5 && ce.cycle == 5);
        {
            RawDb other(path);
            CHECK(other.exec("BEGIN IMMEDIATE;"));
            CHECK(other.exec("UPDATE crystal_epoch SET turn=999, cycle=999, rebase_count=99"
                             " WHERE singleton_id=1;"));
            /* The uncommitted write is invisible to a reader. */
            CrystalEpoch seen;
            CHECK(store.crystal_epoch(seen, err));
            CHECK(seen.turn == 5 && seen.cycle == 5);
            /* A reopen while the transaction is still uncommitted must also
             * see only the last committed snapshot (WAL isolation). */
            store.close();
            CHECK(store.open(path, err));
            CHECK(store.crystal_epoch(seen, err));
            CHECK(seen.turn == 5 && seen.cycle == 5);
            /* Leaving `other`'s scope closes the connection without COMMIT:
             * SQLite rolls the transaction back, exactly like a crash. */
        }
        CrystalEpoch after;
        CHECK(store.crystal_epoch(after, err));
        CHECK(after.turn == 5 && after.cycle == 5);
        CHECK(after.rebase_count == 0);
        CHECK(store.crystal_row_count() == 1);
        /* The floor still accepts forward progress. */
        CHECK(store.advance_epoch(6, 0, 600, ce, err));
        CHECK(ce.turn == 6 && ce.cycle == 0);
        std::cout << "crash safety: uncommitted 999/999 discarded, durable=" << after.turn << "/"
                  << after.cycle << "\n";
    }

    /* ------------------------------------------------------------------ */
    /* H: bounded memory - 10,000 epoch updates keep ONE row and a fixed    */
    /*    footprint (single-row upsert, not append).                        */
    /* ------------------------------------------------------------------ */
    {
        using cyber::epoch::CrystalEpoch;
        const std::string path = (g_scratch / "epoch_h.db").string();
        cleanup(path);
        ContextEpochStore store;
        std::string err;
        CHECK(store.open(path, err));

        CrystalEpoch ce;
        CHECK(store.advance_epoch(0, 0, 0, ce, err)); /* warm-up allocation */
        const long rss_before = rss_kb();
        bool all_ok = true;
        for (uint64_t i = 1; i <= 10000; ++i) {
            all_ok = store.advance_epoch(i, i % 7, i, ce, err) && all_ok;
        }
        const long rss_after = rss_kb();
        CHECK(all_ok);
        CHECK(store.crystal_row_count() == 1);
        CHECK(store.count() == 0); /* the epochs table was never appended to */
        CrystalEpoch durable;
        CHECK(store.crystal_epoch(durable, err));
        CHECK(durable.turn == 10000);
        CHECK(durable.rebase_count == 0);
        std::cout << "bounded memory: 10000 advances rss_delta_kb=" << (rss_after - rss_before)
                  << " crystal_rows=" << store.crystal_row_count()
                  << " epochs_rows=" << store.count() << "\n";
    }

    std::cout << "\n" << (g_fail == 0 ? "ALL TESTS PASSED" : "TESTS FAILED") << " (failures="
              << g_fail << ")\n";
    return g_fail == 0 ? 0 : 1;
}
