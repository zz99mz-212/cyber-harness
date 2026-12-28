// Standalone regression test for the Tesseract projection budget.
//
// Defect under test: a projection could silently drop almost every entity
// (32 emitted / 8,349 dropped on this repo) with no typed truncation marker.
// Invariants:
//   1. No silent drop: every live entity is either emitted or counted in a
//      ProjectionLossReceipt, and any budget truncation is reported as
//      NODATA:projection-truncated:<n>.
//   2. The entity budget is respected.
//   3. The byte budget is respected and configurable.
//   4. Projection is deterministic (same input -> same ids, counts, receipt).

#include "cyber/tesseract.hpp"

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <set>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const std::string& what) {
    if (!cond) {
        ++g_failures;
        std::cerr << "FAIL: " << what << "\n";
    } else {
        std::cout << "ok: " << what << "\n";
    }
}

constexpr size_t kEntityCount = 5000;

cyber::tesseract::TesseractDelta make_big_delta() {
    using namespace cyber::tesseract;
    TesseractDelta d;
    d.producer_plane = AuthorityPlane::FACT;
    d.upsert_entities.reserve(kEntityCount);
    for (size_t i = 0; i < kEntityCount; ++i) {
        Coord24D coord{};
        coord.set_axis(0, static_cast<int16_t>(i % 64));
        coord.set_axis(1, static_cast<int16_t>((i / 64) % 64));
        coord.set_axis(2, static_cast<int16_t>((i / 4096) % 64));
        auto e = TesseractEntity::make(EntityKind::FUNCTION,
                                      "proj::fn_" + std::to_string(i),
                                      "fn_" + std::to_string(i),
                                      AuthorityPlane::FACT,
                                      coord);
        e.location_hint = "src/module/file_" + std::to_string(i % 97) + ".cpp:" +
                          std::to_string(i + 1);
        e.attributes["size_bytes"] = std::to_string(i * 7);
        e.attributes["detail"]     = std::string(i % 13, 'x');
        d.upsert_entities.push_back(std::move(e));
    }
    return d;
}

bool marker_matches(const cyber::tesseract::ProjectedView& view, size_t expected) {
    return view.error == ("NODATA:projection-truncated:" + std::to_string(expected));
}

std::vector<cyber::tesseract::EntityId> id_sequence(
    const cyber::tesseract::ProjectedView& view) {
    std::vector<cyber::tesseract::EntityId> ids;
    ids.reserve(view.entities.size());
    for (const auto& e : view.entities) {
        ids.push_back(e.id);
    }
    return ids;
}

} // namespace

int main() {
    using namespace cyber::tesseract;

    TesseractUniverseRoot root;
    const auto commit = root.commit_delta(make_big_delta());
    check(commit.ok, "seed lattice committed");

    // 1. Default budget (max_entities == 0) covers this synthetic universe.
    const auto full = root.project_to_view(AuthorityPlane::FACT, 4, commit.generation_id);
    check(full.ok, "default projection ok");
    check(full.loss_receipt.total_entities == kEntityCount,
          "default projection sees all live entities");
    check(full.loss_receipt.emitted_entities == kEntityCount,
          "default budget emits every entity (measured 16384/4 MiB default)");
    check(full.loss_receipt.dropped_entities == 0, "default projection drops nothing");
    check(full.error.empty(), "default projection has no truncation marker");
    check(!full.has_more, "default projection has nothing more");

    // 2. Entity budget: exactly capped, explicitly reported, never silent.
    constexpr size_t kCap = 100;
    const auto capped = root.project_to_view(AuthorityPlane::FACT, 4, commit.generation_id, kCap);
    check(capped.ok, "capped projection still ok (lossy, not failed)");
    check(capped.entities.size() == kCap, "entity budget respected");
    check(capped.loss_receipt.emitted_entities == kCap, "receipt emitted matches cap");
    check(capped.loss_receipt.emitted_entities + capped.loss_receipt.dropped_entities ==
              capped.loss_receipt.total_entities,
          "capped projection accounts for every entity");
    check(capped.loss_receipt.dropped_entities == kEntityCount - kCap,
          "capped projection reports exact drop count");
    check(marker_matches(capped, kEntityCount - kCap),
          "capped projection carries NODATA:projection-truncated:<n>");
    check(capped.has_more, "capped projection reports has_more");

    // No overlap and no duplicate between emitted entities.
    std::set<EntityId> seen;
    bool unique = true;
    for (const auto& e : capped.entities) {
        unique = unique && seen.insert(e.id).second;
    }
    check(unique, "capped projection emits no duplicates");

    // 3. Byte budget is enforced and configurable via the documented env knob.
    ::setenv("CYBER_TESSERACT_PROJECTION_MAX_BYTES", "5000", 1);
    const auto byte_limited =
        root.project_to_view(AuthorityPlane::FACT, 4, commit.generation_id);
    ::unsetenv("CYBER_TESSERACT_PROJECTION_MAX_BYTES");
    check(byte_limited.ok, "byte-limited projection ok");
    check(byte_limited.loss_receipt.emitted_entities > 0,
          "byte budget emits at least one entity");
    check(byte_limited.loss_receipt.emitted_entities < kEntityCount,
          "byte budget truncates before the entity budget");
    check(byte_limited.loss_receipt.emitted_entities +
                  byte_limited.loss_receipt.dropped_entities ==
              byte_limited.loss_receipt.total_entities,
          "byte-limited projection accounts for every entity");
    check(marker_matches(byte_limited, byte_limited.loss_receipt.dropped_entities),
          "byte-limited projection is explicitly marked NODATA");

    // 4. Determinism: repeated projections are bit-identical.
    const auto again = root.project_to_view(AuthorityPlane::FACT, 4, commit.generation_id, kCap);
    check(id_sequence(capped) == id_sequence(again), "deterministic entity sequence");
    check(capped.loss_receipt.receipt_sha256 == again.loss_receipt.receipt_sha256,
          "deterministic receipt sha256");
    check(capped.error == again.error, "deterministic truncation marker");

    // 5. Prompt/context projection also reports truncation explicitly.
    const auto prompt = root.project_for_prompt(4000, 4, commit.generation_id);
    check(prompt.ok, "prompt projection ok");
    check(prompt.prompt_text.size() <= 4000, "prompt char budget respected");
    if (prompt.loss_receipt.dropped_entities > 0) {
        check(marker_matches(prompt, prompt.loss_receipt.dropped_entities),
              "prompt projection marks dropped entities as NODATA");
    }

    if (g_failures != 0) {
        std::cerr << g_failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "all projection budget checks passed\n";
    return 0;
}
