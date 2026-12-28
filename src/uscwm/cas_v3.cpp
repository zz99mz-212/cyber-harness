// src/uscwm/cas_v3.cpp
//
// Plan 31 · Wave 8 · Lane L8.2 (REQ-31-16). CAS-v3 GenerationAccumulator:
// strictly sorted path keyset admission with an O(1)-RAM SHA-256 digest chain
// so the generation root never depends on how many workers produced objects.

#include "cyber/uscwm_store.hpp"

#include "cyber/core.hpp"

#include <string>

namespace cyber::uscwm {

namespace {

void append_view(std::string& out, std::string_view value) {
    if (!value.empty()) out.append(value.data(), value.size());
}

}  // namespace

bool GenerationAccumulatorV3::admit_object(std::string_view normalized_path,
                                           std::string_view source_sha256,
                                           std::string_view pipeline_sha256,
                                           std::string* err_out) {
    if (normalized_path.empty()) {
        if (err_out != nullptr) *err_out = "CAS_V3_EMPTY_PATH";
        return false;
    }
    // Strictly increasing keyset: equal is a duplicate, smaller is reordered.
    if (admitted_count_ > 0 && normalized_path <= std::string_view(prev_path_)) {
        if (err_out != nullptr) *err_out = "CAS_V3_OUT_OF_ORDER_OR_DUPLICATE_PATH";
        return false;
    }

    // Length-framed object identity: no field boundary can be shifted by a
    // '|' inside a path, so distinct object tuples never collide by framing.
    std::string frame;
    frame.reserve(128 + normalized_path.size() + source_sha256.size() +
                  pipeline_sha256.size());
    frame += "CYBUSC01|";
    frame += std::to_string(pipeline_sha256.size());
    frame += ':';
    append_view(frame, pipeline_sha256);
    frame += '|';
    frame += std::to_string(normalized_path.size());
    frame += ':';
    append_view(frame, normalized_path);
    frame += '|';
    append_view(frame, source_sha256);

    const std::string object_sha = cyber::core::sha256_hex(frame);

    // Fixed-size chain state: O(1) memory regardless of how many objects the
    // coordinator admits.
    std::string chain = rolling_digest_;
    chain += '|';
    chain += object_sha;
    rolling_digest_ = cyber::core::sha256_hex(chain);

    prev_path_.assign(normalized_path.data(), normalized_path.size());
    ++admitted_count_;
    return true;
}

std::string GenerationAccumulatorV3::finalize_root_sha256() const {
    std::string frame = "GEN_ROOT|";
    frame += std::to_string(admitted_count_);
    frame += '|';
    frame += rolling_digest_;
    return cyber::core::sha256_hex(frame);
}

}  // namespace cyber::uscwm
