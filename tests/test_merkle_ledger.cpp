/* Merkle provenance ledger tests (R30 S06).
 *
 * - root equality against an independent naive split-tree for N in
 *   {1,2,3,5,8,17,64}
 * - every inclusion proof verifies; a wrong leaf or wrong index fails
 * - frontier/leaf persistence round-trips in memory and across a DB reopen
 * - a mutated historical event row is detected with the first bad index
 * - a tampered parent root on reopen is a typed RED, never a silent pass
 */

#include "cyber/core.hpp"
#include "cyber/merkle_ledger.hpp"
#include "cyber/storage.hpp"

#include "scratch_root.hpp"

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                                \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)      \
                      << "\n";                                                          \
            ++g_failed;                                                                 \
            return false;                                                               \
        }                                                                               \
    } while (0)

/* Independent naive split-tree root: same canonical definition, separate code. */
std::string naive_root(const std::vector<std::string>& leaves, size_t lo, size_t hi) {
    if (hi - lo == 1) return leaves[lo];
    size_t k = 1;
    while (k * 2 < (hi - lo)) k *= 2;
    const std::string left = naive_root(leaves, lo, lo + k);
    const std::string right = naive_root(leaves, lo + k, hi);
    return cyber::core::sha256_hex(left + right);
}

fs::path scratch_dir() {
    static test_support::ScratchRoot root;
    return root.path();
}

fs::path fresh_db(const std::string& tag) {
    fs::path db = scratch_dir() / ("merkle_" + tag + "_" +
                                   std::to_string(cyber::core::now_ns()) + ".db");
    std::error_code ec;
    fs::remove(db, ec);
    fs::remove(db.string() + "-wal", ec);
    fs::remove(db.string() + "-shm", ec);
    return db;
}

std::string leaf_for(uint64_t n, uint64_t i) {
    return cyber::core::sha256_hex("merkle-test:" + std::to_string(n) + ":" + std::to_string(i));
}

cyber::storage::EventAppend make_event(uint64_t seq) {
    cyber::storage::EventAppend ev;
    ev.event_id = "ev_" + std::to_string(seq);
    ev.lamport_seq = seq;
    ev.event_kind = "PHASE";
    ev.payload_json = "{\"seq\":" + std::to_string(seq) + "}";
    ev.ts_ns = cyber::core::now_ns() + seq; /* deterministic ordering */
    return ev;
}

/* ------------------------------------------------------------------------- */

bool test_root_equality_and_proofs() {
    const uint64_t counts[] = {1, 2, 3, 5, 8, 17, 64};
    std::cout << "\n  N    merkle_root                                                      "
                 "naive_root                                                       equal\n";
    for (uint64_t n : counts) {
        cyber::storage::MerkleLedger ledger;
        std::vector<std::string> leaves;
        for (uint64_t i = 0; i < n; ++i) {
            leaves.push_back(leaf_for(n, i));
            ledger.append(leaves.back());
        }
        const std::string got = ledger.root();
        const std::string want = naive_root(leaves, 0, leaves.size());
        std::cout << "  " << n << "  " << got << "  " << want << "  "
                  << (got == want ? "YES" : "NO") << "\n";
        CHECK(got == want, "root mismatch for N=" + std::to_string(n));
        CHECK(ledger.size() == n, "size mismatch");
        CHECK(ledger.frontier().size() <= cyber::storage::MerkleLedger::kMaxLevels,
              "frontier exceeded bounded stack");

        for (uint64_t i = 0; i < n; ++i) {
            const auto proof = ledger.proof(i);
            CHECK(cyber::storage::MerkleLedger::verify(leaves[i], i, proof, got),
                  "proof failed for N=" + std::to_string(n) + " index=" + std::to_string(i));
        }

        /* Wrong leaf fails. */
        CHECK(!cyber::storage::MerkleLedger::verify(cyber::core::sha256_hex("wrong"), 0,
                                                    ledger.proof(0), got),
              "wrong leaf verified");
        /* Wrong index fails (the proof's left-sibling coverage is checked). */
        if (n >= 2) {
            CHECK(!cyber::storage::MerkleLedger::verify(leaves[0], 1, ledger.proof(0), got),
                  "wrong index verified");
        }
    }
    ++g_passed;
    return true;
}

bool test_determinism_and_roundtrip() {
    cyber::storage::MerkleLedger a;
    cyber::storage::MerkleLedger b;
    for (uint64_t i = 0; i < 17; ++i) {
        a.append(leaf_for(17, i));
        b.append(leaf_for(17, i));
    }
    CHECK(a.root() == b.root(), "same leaves produced different roots");

    /* In-memory frontier+leaf round-trip. */
    cyber::storage::MerkleLedger restored;
    restored.load(a.frontier(), a.leaves());
    CHECK(restored.root() == a.root(), "restored root differs");
    CHECK(restored.size() == a.size(), "restored size differs");
    for (uint64_t i = 0; i < 17; ++i) {
        CHECK(cyber::storage::MerkleLedger::verify(leaf_for(17, i), i, restored.proof(i),
                                                  restored.root()),
              "restored proof failed");
    }
    /* Frontier-only load supports append/root but not proof. */
    cyber::storage::MerkleLedger frontier_only;
    frontier_only.load_frontier(a.frontier(), a.size());
    CHECK(frontier_only.root() == a.root(), "frontier-only root differs");
    frontier_only.append(leaf_for(17, 17));
    a.append(leaf_for(17, 17));
    CHECK(frontier_only.root() == a.root(), "append after frontier load diverged");

    ++g_passed;
    return true;
}

bool test_db_tamper_detection() {
    const fs::path db = fresh_db("tamper");
    cyber::storage::AsyncWalWriter wal(db.string(), true);

    for (uint64_t i = 1; i <= 8; ++i) {
        const auto wr = wal.append_event(make_event(i));
        CHECK(wr.ok(), "append_event failed: " + wr.error);
    }

    auto clean = wal.verify_ledger();
    CHECK(clean.ok && clean.has_ledger && clean.size == 8,
          "clean ledger did not verify: " + clean.error);
    CHECK(clean.root == wal.merkle_root(), "verify root differs from persisted root");
    CHECK(wal.merkle_status() == "OK", "status not OK: " + wal.merkle_status());

    /* Mutate a historical event row: the canonical digest no longer matches. */
    const auto mut = wal.exec_sync(
        "UPDATE events SET payload_json = '{\"tampered\":true}' WHERE event_id = 'ev_4';");
    CHECK(mut.ok(), "tamper update failed: " + mut.error);

    auto bad = wal.verify_ledger();
    std::cout << "  tampered event index 3 (ev_4): ok=" << (bad.ok ? "true" : "false")
              << " first_bad_index=" << bad.first_bad_index << " error=" << bad.error << "\n";
    CHECK(!bad.ok, "tampered ledger verified");
    CHECK(bad.first_bad_index == 3, "wrong first bad index: " +
                                       std::to_string(bad.first_bad_index));
    CHECK(bad.error.rfind("RED:", 0) == 0, "tamper not typed RED: " + bad.error);

    ++g_passed;
    return true;
}

bool test_db_reopen_and_root_mismatch() {
    const fs::path db = fresh_db("reopen");
    std::string root_before;
    {
        cyber::storage::AsyncWalWriter wal(db.string(), true);
        for (uint64_t i = 1; i <= 5; ++i) {
            const auto wr = wal.append_event(make_event(i));
            CHECK(wr.ok(), "append_event failed: " + wr.error);
        }
        root_before = wal.merkle_root();
        CHECK(root_before.size() == 64, "root not persisted");
    }

    {
        cyber::storage::AsyncWalWriter wal(db.string(), true);
        CHECK(wal.merkle_status() == "OK", "reopen status: " + wal.merkle_status());
        CHECK(wal.merkle_root() == root_before, "root not stable across restart");
        auto vr = wal.verify_ledger();
        CHECK(vr.ok && vr.size == 5, "reopened ledger did not verify: " + vr.error);

        /* Frontier was reloaded: appending continues the same tree. */
        const auto wr = wal.append_event(make_event(6));
        CHECK(wr.ok(), "append after reopen failed: " + wr.error);
        auto vr2 = wal.verify_ledger();
        CHECK(vr2.ok && vr2.size == 6, "post-reopen append did not verify: " + vr2.error);

        /* Tamper the parent root row; the next reopen must be a typed RED. */
        const auto mut = wal.exec_sync(
            "UPDATE merkle_root SET root_sha256 = '" + std::string(64, 'a') + "' WHERE id = 0;");
        CHECK(mut.ok(), "root tamper failed: " + mut.error);
    }

    {
        cyber::storage::AsyncWalWriter wal(db.string(), true);
        std::cout << "  reopen after root tamper status=" << wal.merkle_status() << "\n";
        CHECK(wal.merkle_status() == "RED:MERKLE_ROOT_MISMATCH",
              "root mismatch not typed RED: " + wal.merkle_status());
        auto vr = wal.verify_ledger();
        CHECK(!vr.ok && vr.error == "RED:MERKLE_ROOT_MISMATCH",
              "verify did not report root mismatch: " + vr.error);
    }

    ++g_passed;
    return true;
}

} // namespace

int main() {
    std::cout << "=== Merkle provenance ledger ===\n";
    test_root_equality_and_proofs();
    test_determinism_and_roundtrip();
    test_db_tamper_detection();
    test_db_reopen_and_root_mismatch();

    std::cout << "\nTest groups passed: " << g_passed << " / " << (g_passed + g_failed)
              << "\n";
    return g_failed == 0 ? 0 : 1;
}
