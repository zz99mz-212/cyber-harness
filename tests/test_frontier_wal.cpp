#include "cyber/frontier_wal.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <cassert>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <string>

using namespace cyber::storage;

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " " << (msg)  \
                      << "\n";                                                     \
            ++g_fail;                                                              \
            return false;                                                          \
        }                                                                          \
    } while (0)

struct TempDb {
    std::filesystem::path dir;
    std::string db_path;
    explicit TempDb(const char* tag) {
        const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
        dir = std::filesystem::temp_directory_path() /
              ("cyber_fwal_" + std::string(tag) + "_" + std::to_string(nonce));
        std::filesystem::create_directories(dir);
        db_path = (dir / "cyberd_frontier.db").string();
    }
    ~TempDb() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

bool test_schema_and_chain_tamper() {
    TempDb tmp("chain");
    std::string err;
    {
        FrontierWalStore wal;
        CHECK(wal.open(tmp.db_path, false, &err), "open failed: " + err);
        CHECK(wal.table_count(&err) == FrontierWalStore::kCanonicalTableCount,
              "expected 25 canonical tables");

        std::string sha1, sha2;
        CHECK(wal.append_receipt("homeostasis_ticks", "tick-1", "{\"u\":0.1}", 100, &sha1, &err),
              "append tick-1: " + err);
        CHECK(wal.append_receipt("homeostasis_ticks", "tick-2", "{\"u\":0.2}", 200, &sha2, &err),
              "append tick-2: " + err);
        CHECK(sha1.size() == 64 && sha2.size() == 64 && sha1 != sha2, "distinct 64-hex SHAs");
        CHECK(wal.verify_chain("homeostasis_ticks", &err), "chain valid: " + err);
        CHECK(!wal.append_receipt("bogus_table", "x", "{}", 1, nullptr, &err),
              "unknown receipt table rejected");
    }

    /* Reopen after full object destruction: round-trip equivalence. */
    {
        FrontierWalStore wal;
        CHECK(wal.open(tmp.db_path, true, &err), "reopen ro: " + err);
        CHECK(wal.verify_chain("homeostasis_ticks", &err), "chain survives reopen");
        const auto rows = wal.read_receipts("homeostasis_ticks", 10, &err);
        CHECK(rows.size() == 2 && rows[0].id == "tick-2" && rows[1].id == "tick-1",
              "read_receipts descending order");
    }

    /* Single-field tamper must break verify_chain (fail closed). */
    {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3* raw = nullptr;
        CHECK(api.open_v2(tmp.db_path.c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK,
              "raw open");
        CHECK(api.exec(raw, "UPDATE homeostasis_ticks SET payload_json='{\"u\":9.9}' WHERE id='tick-1';",
                       nullptr, nullptr, nullptr) == SQLITE_OK,
              "raw tamper");
        api.close_v2(raw);

        FrontierWalStore wal;
        CHECK(wal.open(tmp.db_path, true, &err), "reopen after tamper");
        CHECK(!wal.verify_chain("homeostasis_ticks", &err), "tampered chain MUST fail closed");
    }
    return true;
}

bool test_typed_tables_roundtrip() {
    TempDb tmp("typed");
    std::string err;
    FrontierWalStore wal;
    CHECK(wal.open(tmp.db_path, false, &err), "open: " + err);

    CHECK(wal.put_kv("provider_capabilities", "lmstudio", "{\"tier\":\"TIER_B\"}", 10, nullptr, &err),
          "put_kv: " + err);
    auto kv = wal.get_kv("provider_capabilities", "lmstudio", &err);
    CHECK(kv.has_value() && kv->sha256.size() == 64 && kv->value_json == "{\"tier\":\"TIER_B\"}",
          "get_kv roundtrip");

    /* Bi-temporal belief filtering. */
    CHECK(wal.upsert_belief({"sym_a", "status", "ok", "VERIFIED", std::string(64, 'a'), 100, 200, 100}, &err),
          "upsert expired belief");
    CHECK(wal.upsert_belief({"sym_a", "status", "fixed", "VERIFIED", std::string(64, 'b'), 200, 0, 200}, &err),
          "upsert active belief");
    const auto at_150 = wal.query_beliefs("sym_a", 150, 10, &err);
    CHECK(at_150.size() == 1 && at_150[0].object_val == "ok", "belief valid at t=150");
    const auto at_250 = wal.query_beliefs("sym_a", 250, 10, &err);
    CHECK(at_250.size() == 1 && at_250[0].object_val == "fixed", "belief valid at t=250");

    /* Bi-temporal SYNAPSE edges. */
    CHECK(wal.upsert_synapse_edge({"n1", "n2", 0.8, 10, 50, 10}, &err), "edge1");
    CHECK(wal.upsert_synapse_edge({"n2", "n3", 0.9, 10, 0, 10}, &err), "edge2");
    CHECK(wal.load_synapse_edges(30).size() == 2, "2 active edges at t=30");
    CHECK(wal.load_synapse_edges(100).size() == 1, "1 active edge at t=100");

    /* Masked observation pointer. */
    CHECK(wal.put_masked_observation({"chk_1", "", "raw diagnostic output", 0, 55}, &err), "put obs");
    auto obs = wal.get_masked_observation("chk_1", &err);
    CHECK(obs.has_value() && obs->raw_text == "raw diagnostic output" && obs->sha256.size() == 64,
          "get obs roundtrip");

    /* Bridge calibration + conversation branch isolation. */
    CHECK(wal.upsert_bridge_calibration({"b1", "TIER_A", "procrustes", "phys", "qwen", 64, 128, 32, 1.0,
                                         std::string(64, 'c'), "{}", 77}, &err), "put bridge");
    CHECK(wal.list_bridge_calibrations().size() == 1, "1 bridge calibration");

    CHECK(wal.append_conversation_turn({"t1", "c1", "", "main", "user", "chat_fast", "hi", "", 1}, &err), "t1");
    CHECK(wal.append_conversation_turn({"t2", "c1", "t1", "alt", "assistant", "chat_deep", "branch", "", 2}, &err), "t2");
    CHECK(wal.list_conversation_turns("c1", "main").size() == 1, "branch main has 1 turn");
    CHECK(wal.list_conversation_turns("c1", "alt").size() == 1, "branch alt has 1 turn");
    CHECK(wal.list_conversation_turns("c1").size() == 2, "all branches have 2 turns");

    CHECK(derive_frontier_db_path("build/cyberd_control.db") == "build/cyberd_frontier.db",
          "derive_frontier_db_path");
    return true;
}

} // namespace

int main() {
    auto run = [](const char* name, bool (*fn)()) {
        if (fn()) {
            std::cout << "[PASS] " << name << "\n";
            ++g_pass;
        }
    };
    run("schema_and_chain_tamper", test_schema_and_chain_tamper);
    run("typed_tables_roundtrip", test_typed_tables_roundtrip);
    std::cout << "test_frontier_wal: " << g_pass << " passed, " << g_fail << " failed\n";
    return g_fail == 0 ? 0 : 1;
}
