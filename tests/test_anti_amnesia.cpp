/* U29 AntiAmnesiaLattice cut-wire tests (Plan 31, CW_31_07).
 *
 * Cases:
 *   merkle_100pct_across_90pct_gc : CW_31_07 canonical probe - pin exactly 100
 *                                    operator directives, reclaim 90% of the
 *                                    store; identical Merkle root, 100/100
 *                                    recall, transient rows really reclaimed.
 *   merkle_150_pins_across_90pct_gc : pin 100 axioms + 50 refuted baselines +
 *                                    1000 transient traces, reclaim 90% of the
 *                                    store; the pinned Merkle root is
 *                                    bit-identical before/after,
 *                                    pinned_verified is unchanged, and recall
 *                                    of all 150 pinned items is 100%.
 *   transient_reclaim_and_idempotent: transient traces are reclaimed and an
 *                                    immediately repeated GC is idempotent
 *                                    (empty plan, 0 bytes, unchanged root,
 *                                    no further pinned work).
 *   verified_recipe_cold_archive   : verified recipes are serialized into the
 *                                    SQLite manifest + content files BEFORE
 *                                    eviction and re-hydrate to the identical
 *                                    content SHA.
 *   buggy_gc_drops_one_pin        : a plan with one pinned index injected fails
 *                                  closed with RED:pinned-amnesia-violation
 *                                  naming the exact missing id, while the clean
 *                                  plan is GC_SAFE (non-vacuous).
 *   corrupted_archive_detected    : one flipped byte in the archived content is
 *                                  a typed RED:archive-sha-mismatch, never a
 *                                  silent accept.
 *   refuted_baseline_survives     : RefutedBaseline rows are never evicted.
 *   eviction_order               : transient traces go before verified recipes.
 *   pin_contract                 : idempotent pins, typed NODATA without a
 *                                  receipt, explicit capacity refusal.
 *   merkle_contract              : insertion-order independence and class
 *                                  sensitivity of the pinned root.
 */

#include "cyber/anti_amnesia.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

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

using cyber::memory::AntiAmnesiaLattice;
using cyber::memory::MemoryItem;
using cyber::memory::RetentionClass;

std::string temp_dir(const char* tag) {
    const std::string dir =
        std::string("/tmp/opencode/u29_") + tag + "_" + std::to_string(::getpid());
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    return dir;
}

std::string find_archive_content_file(const std::string& dir) {
    std::error_code ec;
    for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (it->path().extension() == ".bin") return it->path().string();
    }
    return {};
}

const MemoryItem* find_item(const AntiAmnesiaLattice& lat, const std::string& id) {
    for (const auto& it : lat.items()) {
        if (it.id == id) return &it;
    }
    return nullptr;
}

bool test_merkle_150_pins_across_90pct_gc() {
    AntiAmnesiaLattice lat(4096);

    std::vector<std::string> pinned;
    pinned.reserve(150);
    for (int i = 0; i < 100; ++i) {
        pinned.push_back(lat.pin_axiom(
            "operator axiom #" + std::to_string(i) + ": signed directive survives every GC",
            cyber::core::sha256_hex("receipt:" + std::to_string(i))));
    }
    for (int i = 0; i < 50; ++i) {
        pinned.push_back(lat.pin_refuted_baseline(
            "refuted baseline #" + std::to_string(i) + ": never re-learn this failure",
            cyber::core::sha256_hex("witness:" + std::to_string(i))));
    }
    CHECK(pinned.size() == 150, "did not pin 150 items");
    for (int i = 0; i < 1000; ++i) {
        lat.add_transient_trace("transient trace " + std::to_string(i), 200);
    }

    const uint64_t total  = lat.total_bytes();
    const uint64_t target = total * 9 / 10; /* reclaim 90% of the store */
    const std::string root_before = lat.merkle_pinned_root();
    CHECK(lat.pinned_verified_count() == 150, "pinned count before is not 150");

    const auto rec = lat.run_gc(target);
    std::cout << "  total=" << total << " target=" << target
              << " reclaimed=" << rec.bytes_reclaimed
              << " transient=" << rec.evicted_transient
              << " verified=" << rec.evicted_verified << " verdict=" << rec.verdict << "\n";

    CHECK(rec.verdict == "GC_SAFE", "90% GC was not safe");
    CHECK(rec.missing_pinned_id.empty(), "a safe GC reported a missing pinned id");
    CHECK(rec.merkle_pinned_root_before == rec.merkle_pinned_root_after,
          "pinned Merkle root changed across GC");
    CHECK(rec.merkle_pinned_root_after == lat.merkle_pinned_root(),
          "receipt root does not match the live lattice");
    CHECK(rec.merkle_pinned_root_before == root_before, "receipt before-root mismatch");
    CHECK(rec.pinned_verified_before == 150, "pinned_verified_before is not 150");
    CHECK(rec.pinned_verified_after == 150, "pinned_verified_after is not 150");
    CHECK(rec.bytes_reclaimed >= target, "did not reclaim the requested bytes");
    CHECK(rec.evicted_transient > 0, "no transient trace was evicted");
    CHECK(rec.evicted_verified == 0,
          "a verified recipe was evicted while transient traces were still available");
    CHECK(lat.verify_pinned_recall(pinned), "pinned recall is not 150/150");
    CHECK(lat.size() == 150 + (1000 - rec.evicted_transient),
          "unexpected survivor count");

    ++g_passed;
    return true;
}

/* CW_31_07 canonical probe: exactly 100 pinned operator directives, then an
 * aggressive GC targeting 90% reclaim. The pinned Merkle root must be
 * bit-identical and all 100 directives must be recalled, while the transient
 * class is actually reclaimed (never a no-op GC). */
bool test_merkle_100pct_across_90pct_gc() {
    AntiAmnesiaLattice lat(4096);

    std::vector<std::string> pinned;
    pinned.reserve(100);
    for (int i = 0; i < 100; ++i) {
        pinned.push_back(lat.pin_axiom(
            "operator directive #" + std::to_string(i) + ": signed axiom survives 90% GC",
            cyber::core::sha256_hex("directive-receipt:" + std::to_string(i))));
    }
    CHECK(pinned.size() == 100, "did not pin 100 directives");
    for (int i = 0; i < 1000; ++i) {
        lat.add_transient_trace("transient trace " + std::to_string(i), 200);
    }

    const uint64_t total  = lat.total_bytes();
    const uint64_t target = total * 9 / 10; /* reclaim 90% of the store */
    const std::string root_before = lat.merkle_pinned_root();
    CHECK(lat.pinned_verified_count() == 100, "pinned count before is not 100");

    const auto rec = lat.run_gc(target);
    std::cout << "  total=" << total << " target=" << target
              << " reclaimed=" << rec.bytes_reclaimed
              << " transient=" << rec.evicted_transient
              << " verified=" << rec.evicted_verified << " verdict=" << rec.verdict << "\n";

    CHECK(rec.verdict == "GC_SAFE", "90% GC was not safe");
    CHECK(rec.missing_pinned_id.empty(), "a safe GC reported a missing pinned id");
    CHECK(rec.merkle_pinned_root_before == rec.merkle_pinned_root_after,
          "pinned Merkle root changed across GC");
    CHECK(rec.merkle_pinned_root_before == root_before, "receipt before-root mismatch");
    CHECK(rec.merkle_pinned_root_after == lat.merkle_pinned_root(),
          "receipt root does not match the live lattice");
    CHECK(rec.pinned_verified_before == 100, "pinned_verified_before is not 100");
    CHECK(rec.pinned_verified_after == 100, "pinned_verified_after is not 100");
    CHECK(rec.bytes_reclaimed >= target, "did not reclaim the requested bytes");
    CHECK(rec.evicted_transient > 0, "GC was a no-op: no transient trace was evicted");
    CHECK(rec.evicted_verified == 0,
          "a verified recipe was evicted while transient traces were still available");
    CHECK(lat.verify_pinned_recall(pinned), "pinned recall is not 100/100");

    ++g_passed;
    return true;
}

bool test_transient_reclaim_and_idempotent() {
    AntiAmnesiaLattice lat(4096);
    std::vector<std::string> pinned;
    for (int i = 0; i < 100; ++i) {
        pinned.push_back(lat.pin_axiom("axiom " + std::to_string(i),
                                       cyber::core::sha256_hex("r:" + std::to_string(i))));
    }
    for (int i = 0; i < 1000; ++i) {
        lat.add_transient_trace("trace " + std::to_string(i), 100);
    }

    const std::string root = lat.merkle_pinned_root();
    const auto        first = lat.run_gc(UINT64_MAX);
    CHECK(first.verdict == "GC_SAFE", "draining GC was not safe");
    CHECK(first.bytes_reclaimed > 0, "transient traces were not reclaimed");
    CHECK(first.evicted_transient == 1000, "not every transient trace was reclaimed");
    CHECK(first.merkle_pinned_root_before == root &&
              first.merkle_pinned_root_after == root,
          "pinned root changed across the draining GC");

    /* Second run: nothing evictable is left. Idempotent means no bytes, no
     * plan, an unchanged pinned root and zero further pinned work. */
    CHECK(lat.plan_evictions(UINT64_MAX).empty(), "second GC still has a plan");
    const auto second = lat.run_gc(UINT64_MAX);
    CHECK(second.verdict == "GC_SAFE", "second GC was not safe");
    CHECK(second.bytes_reclaimed == 0, "second GC reclaimed bytes");
    CHECK(second.evicted_transient == 0 && second.evicted_verified == 0,
          "second GC evicted something");
    CHECK(second.pinned_verified_before == 100 && second.pinned_verified_after == 100,
          "second GC changed the pinned count");
    CHECK(second.merkle_pinned_root_before == root &&
              second.merkle_pinned_root_after == root,
          "second GC changed the pinned root");
    CHECK(lat.verify_pinned_recall(pinned), "pinned recall lost after the second GC");
    std::cout << "  first reclaimed=" << first.bytes_reclaimed
              << " transient=" << first.evicted_transient
              << " second reclaimed=" << second.bytes_reclaimed
              << " second verdict=" << second.verdict << "\n";

    ++g_passed;
    return true;
}

bool test_verified_recipe_cold_archive() {
    const std::string dir = temp_dir("cold_archive");
    AntiAmnesiaLattice lat(64);
    lat.pin_axiom("operator axiom", "receipt");
    lat.add_transient_trace("transient", 10);

    std::vector<std::string> recipe_ids;
    std::vector<std::string> recipe_shas;
    for (int i = 0; i < 2; ++i) {
        const std::string id = lat.add_verified_recipe("verified recipe " + std::to_string(i),
                                                      128);
        const MemoryItem* it = find_item(lat, id);
        CHECK(it != nullptr, "recipe was not stored");
        recipe_ids.push_back(id);
        recipe_shas.push_back(it->content_sha256);
    }

    CHECK(lat.configure_cold_archive(dir), "could not configure the cold archive");
    CHECK(lat.has_cold_archive(), "cold archive is not enabled");
    CHECK(!lat.cold_archive_path().empty(), "cold archive manifest path is empty");

    const auto rec = lat.run_gc(UINT64_MAX);
    std::cout << "  archived=" << rec.cold_archived_count
              << " verified=" << rec.evicted_verified
              << " status=" << rec.cold_archive_status << " verdict=" << rec.verdict << "\n";
    CHECK(rec.verdict == "GC_SAFE", "archiving GC was not safe");
    CHECK(rec.evicted_verified == 2, "both recipes were not evicted");
    CHECK(rec.cold_archived_count == rec.evicted_verified,
          "a recipe was evicted without being cold-archived first");
    CHECK(rec.cold_archive_status == "OK", "cold archive status is not OK");
    CHECK(!find_archive_content_file(dir).empty(), "no archive content file exists on disk");
    CHECK(std::filesystem::exists(lat.cold_archive_path()), "manifest does not exist on disk");

    for (std::size_t i = 0; i < recipe_ids.size(); ++i) {
        const auto reh = lat.rehydrate(recipe_ids[i]);
        CHECK(reh.status == "OK", "re-hydration did not succeed");
        CHECK(reh.archived_sha256 == recipe_shas[i], "archived SHA differs from the item SHA");
        CHECK(reh.recomputed_sha256 == recipe_shas[i], "recomputed SHA differs from the item SHA");
        CHECK(reh.content == "verified recipe " + std::to_string(i) + "|",
              "re-hydrated content differs from the archived content");
    }

    CHECK(lat.rehydrate("recipe:does-not-exist").status == "NODATA:archive-miss",
          "an unknown id was not a typed archive miss");

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    ++g_passed;
    return true;
}

bool test_corrupted_archive_detected() {
    const std::string dir = temp_dir("corrupt_archive");
    AntiAmnesiaLattice lat(64);
    const std::string id = lat.add_verified_recipe("recipe payload to corrupt", 64);
    const MemoryItem* it = find_item(lat, id);
    CHECK(it != nullptr, "recipe was not stored");
    const std::string sha = it->content_sha256;

    CHECK(lat.configure_cold_archive(dir), "could not configure the cold archive");
    const auto rec = lat.run_gc(UINT64_MAX);
    CHECK(rec.cold_archived_count == 1, "recipe was not archived");

    const std::string clean = lat.rehydrate(id).status;
    CHECK(clean == "OK", "clean re-hydration was not OK");

    const std::string bin = find_archive_content_file(dir);
    CHECK(!bin.empty(), "no archive content file to corrupt");
    {
        std::fstream f(bin, std::ios::in | std::ios::out | std::ios::binary);
        CHECK(static_cast<bool>(f), "could not open the archive content file");
        char byte = 0;
        f.get(byte);
        CHECK(static_cast<bool>(f), "could not read the archive content file");
        byte = static_cast<char>(byte ^ 0x01); /* flip exactly one bit */
        f.seekp(0);
        f.put(byte);
        f.flush();
        CHECK(static_cast<bool>(f), "could not write the corrupted byte");
    }

    const auto bad = lat.rehydrate(id);
    std::cout << "  corrupted re-hydration: status=" << bad.status << "\n";
    CHECK(bad.status == "RED:archive-sha-mismatch", "corruption was not detected");
    CHECK(bad.status != "OK", "corruption was silently accepted");
    CHECK(bad.recomputed_sha256 != bad.archived_sha256, "the SHAs still match after corruption");
    CHECK(bad.archived_sha256 == sha, "the archived SHA was not the original one");

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    ++g_passed;
    return true;
}

bool test_buggy_gc_drops_one_pin() {
    AntiAmnesiaLattice lat(512);
    std::vector<std::string> pins;
    for (int i = 0; i < 10; ++i) {
        pins.push_back(lat.pin_axiom("axiom " + std::to_string(i),
                                     cyber::core::sha256_hex("r:" + std::to_string(i))));
    }
    for (int i = 0; i < 100; ++i) {
        lat.add_transient_trace("trace " + std::to_string(i), 100);
    }

    const auto plan = lat.plan_evictions(5000);
    CHECK(!plan.empty(), "plan is empty");

    std::size_t pin_index = lat.items().size();
    for (std::size_t i = 0; i < lat.items().size(); ++i) {
        if (lat.items()[i].cls == RetentionClass::PinnedAxiom) {
            pin_index = i;
            break;
        }
    }
    CHECK(pin_index < lat.items().size(), "no pinned row found");
    CHECK(std::find(plan.begin(), plan.end(), pin_index) == plan.end(),
          "the clean plan already selects a pinned row");

    /* Non-vacuity: the very same plan without the injected pin is safe. */
    AntiAmnesiaLattice clean = lat;
    const auto clean_rec = clean.apply_evictions(plan);
    CHECK(clean_rec.verdict == "GC_SAFE", "the clean plan was not safe");
    CHECK(clean_rec.bytes_reclaimed > 0, "the clean plan reclaimed nothing");
    CHECK(clean_rec.missing_pinned_id.empty(), "the clean plan reported a missing pin");

    auto buggy_plan = plan;
    buggy_plan.push_back(pin_index); /* the planted defect */
    const std::string pin_id = lat.items()[pin_index].id;
    const auto rec = lat.apply_evictions(buggy_plan);
    std::cout << "  buggy plan: verdict=" << rec.verdict
              << " pinned=" << rec.pinned_verified_before << "->"
              << rec.pinned_verified_after << " missing=" << rec.missing_pinned_id << "\n";

    CHECK(rec.verdict == "RED:pinned-amnesia-violation", "buggy GC did not fail closed");
    CHECK(rec.missing_pinned_id == pin_id, "the receipt did not name the exact missing pin");
    CHECK(rec.merkle_pinned_root_before != rec.merkle_pinned_root_after,
          "dropping a pinned row left the Merkle root unchanged");
    CHECK(rec.pinned_verified_after + 1 == rec.pinned_verified_before,
          "pinned count did not drop by exactly one");
    const std::vector<std::string> one{pin_id};
    CHECK(!lat.verify_pinned_recall(one), "recall accepted a forgotten pin");

    ++g_passed;
    return true;
}

bool test_refuted_baseline_survives() {
    AntiAmnesiaLattice lat(256);
    std::vector<std::string> keep;
    for (int i = 0; i < 20; ++i) {
        keep.push_back(lat.pin_axiom("axiom " + std::to_string(i),
                                     cyber::core::sha256_hex("r:" + std::to_string(i))));
    }
    for (int i = 0; i < 5; ++i) {
        keep.push_back(lat.pin_refuted_baseline("refuted hypothesis " + std::to_string(i),
                                               cyber::core::sha256_hex("w:" + std::to_string(i))));
    }
    for (int i = 0; i < 50; ++i) {
        lat.add_transient_trace("trace " + std::to_string(i), 100);
    }

    const std::string root = lat.merkle_pinned_root();
    const auto rec         = lat.run_gc(UINT64_MAX); /* evict everything evictable */
    CHECK(rec.verdict == "GC_SAFE", "aggressive GC was not safe");
    CHECK(rec.pinned_verified_before == 25 && rec.pinned_verified_after == 25,
          "refuted/axiom count changed");
    CHECK(rec.merkle_pinned_root_before == root && rec.merkle_pinned_root_after == root,
          "pinned root changed");
    CHECK(rec.evicted_transient == 50, "transient rows survived");
    CHECK(lat.verify_pinned_recall(keep), "refuted baseline or axiom was forgotten");

    ++g_passed;
    return true;
}

bool test_eviction_order() {
    AntiAmnesiaLattice lat(256);
    for (int i = 0; i < 10; ++i) {
        lat.add_verified_recipe("recipe " + std::to_string(i), 10);
    }
    for (int i = 0; i < 10; ++i) {
        lat.add_transient_trace("trace " + std::to_string(i), 10);
    }

    const auto small = lat.plan_evictions(50); /* five rows */
    CHECK(small.size() == 5, "unexpected small plan size");
    for (const std::size_t idx : small) {
        CHECK(lat.items()[idx].cls == RetentionClass::TransientTrace,
              "a verified recipe was selected before every transient trace");
    }

    const auto big = lat.plan_evictions(150);
    CHECK(big.size() == 15, "unexpected big plan size");
    bool seen_verified = false;
    for (const std::size_t idx : big) {
        if (lat.items()[idx].cls == RetentionClass::VerifiedRecipe) {
            seen_verified = true;
        } else {
            CHECK(!seen_verified, "a transient trace was selected after a verified recipe");
        }
    }
    CHECK(seen_verified, "the big plan never reached verified recipes");

    ++g_passed;
    return true;
}

bool test_pin_contract() {
    AntiAmnesiaLattice lat(2);
    const std::string a = lat.pin_axiom("same axiom", "receipt-a");
    const std::string b = lat.pin_axiom("same axiom", "receipt-a");
    CHECK(a == b, "identical pins produced different ids");
    CHECK(lat.size() == 1, "identical pins were stored twice");
    CHECK(a.rfind("NODATA:", 0) != 0, "valid pin returned NODATA");

    CHECK(lat.pin_axiom("", "receipt-a").rfind("NODATA:", 0) == 0,
          "pin without text was accepted");
    CHECK(lat.pin_axiom("text", "").rfind("NODATA:", 0) == 0,
          "pin without a receipt was accepted");

    lat.add_transient_trace("fills capacity", 1);
    CHECK(lat.size() == 2, "capacity setup failed");
    CHECK(lat.add_verified_recipe("over capacity", 1).rfind("NODATA:", 0) == 0,
          "insert beyond capacity was accepted");

    ++g_passed;
    return true;
}

bool test_merkle_contract() {
    AntiAmnesiaLattice ab;
    AntiAmnesiaLattice ba;
    ab.pin_axiom("alpha", "r1");
    ab.pin_axiom("beta", "r2");
    ba.pin_axiom("beta", "r2");
    ba.pin_axiom("alpha", "r1");
    CHECK(ab.merkle_pinned_root() == ba.merkle_pinned_root(),
          "pinned root depends on insertion order");

    AntiAmnesiaLattice refuted;
    refuted.pin_refuted_baseline("alpha", "r1");
    CHECK(refuted.merkle_pinned_root() != ab.merkle_pinned_root(),
          "class is not bound into the pinned root");

    AntiAmnesiaLattice empty;
    CHECK(empty.merkle_pinned_root().size() == 64, "empty root is not a 64-hex digest");

    ++g_passed;
    return true;
}

} // namespace

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--case") {
            only = argv[i + 1];
            break;
        }
    }

    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"merkle_100pct_across_90pct_gc", test_merkle_100pct_across_90pct_gc},
        {"merkle_150_pins_across_90pct_gc", test_merkle_150_pins_across_90pct_gc},
        {"transient_reclaim_and_idempotent", test_transient_reclaim_and_idempotent},
        {"verified_recipe_cold_archive", test_verified_recipe_cold_archive},
        {"corrupted_archive_detected", test_corrupted_archive_detected},
        {"buggy_gc_drops_one_pin", test_buggy_gc_drops_one_pin},
        {"refuted_baseline_survives", test_refuted_baseline_survives},
        {"eviction_order", test_eviction_order},
        {"pin_contract", test_pin_contract},
        {"merkle_contract", test_merkle_contract},
    };

    std::cout << "=== U29 AntiAmnesiaLattice (CW_31_07) ===\n";
    bool ran = false;
    for (const auto& c : cases) {
        if (!only.empty() && only != c.name) continue;
        c.fn();
        ran = true;
    }
    if (!only.empty() && !ran) {
        std::cout << "NODATA:unknown-case " << only << "\n";
        return 2;
    }

    std::cout << "\nTest groups passed: " << g_passed << " / " << (g_passed + g_failed) << "\n";
    return g_failed == 0 ? 0 : 1;
}
