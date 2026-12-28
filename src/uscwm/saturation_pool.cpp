// src/uscwm/saturation_pool.cpp
//
// Plan 31 · Wave 8 · Lane L8.2 (REQ-31-18). Saturation-v5 bounded-window
// monotonic ordered-commit coordinator: workers finish out of order, the
// single writer flushes strictly by ordinal so CAS-v3 always sees a sorted
// path keyset.

#include "cyber/uscwm_store.hpp"

#include "cyber/ccx_pool.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace cyber::uscwm {

const cyber::runtime::ZenCcxTopology& detected_saturation_topology() {
    static const cyber::runtime::ZenCcxTopology topo =
        cyber::runtime::ZenCcxTopology::detect_from_sysfs();
    return topo;
}

size_t recommended_saturation_window_from_topology(size_t requested_max_window) {
    if (requested_max_window > 0) return requested_max_window;
    const auto& topo = detected_saturation_topology();
    const size_t cores = std::max<size_t>(1, topo.ordered_cpus.size());
    return cores * 32u;
}

size_t SaturationOrderedCommitter::submit_and_flush(PendingCommit item,
                                                    GenerationAccumulatorV3& acc,
                                                    std::string_view pipeline_sha256,
                                                    std::string* err_out) {
    const size_t effective_window = recommended_saturation_window_from_topology(max_window_);
    if (item.ordinal < next_commit_) {
        if (err_out != nullptr) *err_out = "SATURATION_STALE_ORDINAL";
        return 0;
    }
    const auto pos = std::lower_bound(
        pending_.begin(), pending_.end(), item.ordinal,
        [](const PendingCommit& pending, uint64_t ordinal) { return pending.ordinal < ordinal; });
    if (pos != pending_.end() && pos->ordinal == item.ordinal) {
        if (err_out != nullptr) *err_out = "SATURATION_DUPLICATE_ORDINAL";
        return 0;
    }
    if (pending_.size() >= effective_window) {
        if (err_out != nullptr) *err_out = "SATURATION_WINDOW_FULL";
        return 0;
    }
    pending_.insert(pos, std::move(item));

    size_t committed = 0;
    while (!pending_.empty() && pending_.front().ordinal == next_commit_) {
        if (!acc.admit_object(pending_.front().normalized_path,
                              pending_.front().source_sha256,
                              pipeline_sha256, err_out)) {
            return committed;
        }
        pending_.erase(pending_.begin());
        ++next_commit_;
        ++committed;
    }
    return committed;
}

}  // namespace cyber::uscwm
