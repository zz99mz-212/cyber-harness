// P6 - Closed-form cache locality (Plan 31 §4.3 P6, Appendix J.3, REQ-31-21).
//
// FS-1..FS-4: a 64B line is an update-domain unit. Bucket every struct field
// into the line(s) it touches, keep a domain bitmask per line, and flag a line
// that mixes a mutable domain (WriteHot / Atomic) with any other domain. This
// is the closed-form version of the repo-awareness/cache_locality rule set.
//
// ST-1: symbolic loop stride conflict. With `sets` cache sets, an access whose
// line stride is a multiple of `sets` keeps hitting one set; two accesses whose
// line strides share such a multiple collide with each other. WS-1/WS-2 is the
// summed byte span against the cache capacity.

#include "cyber/community_drift.hpp"

#include <algorithm>
#include <limits>
#include <numeric>
#include <unordered_map>

namespace cyber::uscwm {
namespace {

bool is_mutable(FieldDomain d) noexcept {
    return d == FieldDomain::WriteHot || d == FieldDomain::Atomic;
}

uint32_t domain_bit(FieldDomain d) noexcept {
    return 1u << static_cast<uint32_t>(d);
}

uint64_t sat_add(uint64_t a, uint64_t b) noexcept {
    const uint64_t max = std::numeric_limits<uint64_t>::max();
    return (a > max - b) ? max : a + b;
}

uint64_t sat_mul(uint64_t a, uint64_t b) noexcept {
    if (a == 0 || b == 0) return 0;
    const uint64_t max = std::numeric_limits<uint64_t>::max();
    return (a > max / b) ? max : a * b;
}

uint64_t gcd_u64(uint64_t a, uint64_t b) noexcept {
    while (b != 0) {
        const uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

// Line advance of a stride: a sub-line stride still walks consecutive lines,
// so the effective advance is at least one line.
uint64_t stride_lines(int64_t stride_bytes, uint32_t line_bytes) noexcept {
    if (stride_bytes == 0 || line_bytes == 0) return 0;
    const uint64_t mag =
        stride_bytes < 0
            ? static_cast<uint64_t>(-(stride_bytes + 1)) + 1u
            : static_cast<uint64_t>(stride_bytes);
    const uint64_t lines = mag / line_bytes;
    return lines == 0 ? 1 : lines;
}

} // namespace

FalseSharingReport analyze_false_sharing(
    const std::vector<StructFieldLayout>& fields, uint32_t line_bytes) {
    FalseSharingReport report{};
    if (line_bytes == 0) line_bytes = 64;

    struct LineBucket {
        uint32_t mask = 0;
        std::vector<uint32_t> field_ids;
    };
    std::unordered_map<uint32_t, LineBucket> lines;

    for (uint32_t i = 0; i < fields.size(); ++i) {
        const StructFieldLayout& f = fields[i];
        const uint32_t last = f.byte_offset + (f.byte_size > 1 ? f.byte_size - 1 : 0);
        const uint32_t l0 = f.byte_offset / line_bytes;
        const uint32_t l1 = last / line_bytes;
        if (l1 > l0) ++report.straddling_fields;
        for (uint32_t l = l0; l <= l1; ++l) {
            LineBucket& bucket = lines[l];
            bucket.mask |= domain_bit(f.domain);
            bucket.field_ids.push_back(i);
        }
    }

    std::vector<uint32_t> line_ids;
    line_ids.reserve(lines.size());
    for (const auto& [line, bucket] : lines) {
        (void)bucket;
        line_ids.push_back(line);
    }
    std::sort(line_ids.begin(), line_ids.end());

    for (uint32_t line : line_ids) {
        const LineBucket& bucket = lines[line];
        const bool has_mutable =
            (bucket.mask & (domain_bit(FieldDomain::WriteHot) |
                            domain_bit(FieldDomain::Atomic))) != 0;
        if (has_mutable && __builtin_popcount(bucket.mask) >= 2) {
            ++report.conflict_lines;
        }
        for (size_t a = 0; a < bucket.field_ids.size(); ++a) {
            for (size_t b = a + 1; b < bucket.field_ids.size(); ++b) {
                const uint32_t ia = bucket.field_ids[a];
                const uint32_t ib = bucket.field_ids[b];
                const FieldDomain da = fields[ia].domain;
                const FieldDomain db = fields[ib].domain;
                if (da == db) continue;
                if (!is_mutable(da) && !is_mutable(db)) continue;
                report.conflicts.push_back(
                    FalseSharingPair{line, ia, ib, da, db});
            }
        }
    }
    std::sort(report.conflicts.begin(), report.conflicts.end(),
              [](const FalseSharingPair& x, const FalseSharingPair& y) {
                  if (x.line != y.line) return x.line < y.line;
                  if (x.field_a != y.field_a) return x.field_a < y.field_a;
                  return x.field_b < y.field_b;
              });
    report.conflict_pairs =
        static_cast<uint32_t>(report.conflicts.size());
    return report;
}

LoopStrideReport classify_loop_strides(
    const std::vector<LoopAccess>& accesses, uint32_t line_bytes,
    uint64_t capacity_bytes, uint32_t associativity) {
    LoopStrideReport report{};
    if (line_bytes == 0) line_bytes = 64;
    if (associativity == 0) associativity = 1;
    const uint64_t set_bytes = sat_mul(line_bytes, associativity);
    const uint64_t sets = set_bytes == 0 ? 0 : capacity_bytes / set_bytes;
    report.sets = static_cast<uint32_t>(std::min<uint64_t>(sets, 0xFFFFFFFFull));

    if (accesses.empty()) {
        report.stride_class = StrideClass::Unit;
        return report;
    }

    // WS-1/WS-2: summed span of every reference, saturating.
    uint64_t working_set = 0;
    for (const LoopAccess& a : accesses) {
        const uint64_t step =
            a.stride_bytes < 0
                ? static_cast<uint64_t>(-(a.stride_bytes + 1)) + 1u
                : static_cast<uint64_t>(a.stride_bytes);
        const uint64_t span =
            a.elements == 0 ? 0 : sat_add(sat_mul(a.elements - 1, step),
                                         a.element_bytes);
        working_set = sat_add(working_set, span);
    }
    report.working_set_bytes = working_set;
    report.working_set_overflow = working_set > capacity_bytes;

    std::vector<uint64_t> lines;
    lines.reserve(accesses.size());
    bool any_negative = false;
    bool any_zero = false;
    bool all_unit = true;
    size_t nonzero = 0;
    for (const LoopAccess& a : accesses) {
        if (a.stride_bytes < 0) any_negative = true;
        if (a.stride_bytes == 0) any_zero = true;
        if (a.stride_bytes != 0) ++nonzero;
        if (a.stride_bytes != static_cast<int64_t>(a.element_bytes)) all_unit = false;
        lines.push_back(stride_lines(a.stride_bytes, line_bytes));
    }

    uint64_t g = 0;
    for (uint64_t l : lines) {
        if (l != 0) g = (g == 0) ? l : gcd_u64(g, l);
    }
    report.stride_gcd_lines = static_cast<uint32_t>(std::min<uint64_t>(g, 0xFFFFFFFFull));

    const bool self_conflict =
        report.sets != 0 && g != 0 && (g % report.sets) == 0;
    report.stride_conflict = self_conflict;

    if (report.sets != 0) {
        for (size_t i = 0; i < lines.size(); ++i) {
            for (size_t j = i + 1; j < lines.size(); ++j) {
                if (lines[i] == 0 || lines[j] == 0) continue;
                const uint64_t pair_gcd = gcd_u64(lines[i], lines[j]);
                if (pair_gcd != 0 && (pair_gcd % report.sets) == 0) {
                    report.conflicting_pairs.emplace_back(i, j);
                }
            }
        }
    }
    if (!report.conflicting_pairs.empty()) report.stride_conflict = true;

    if (any_negative || (any_zero && nonzero > 0)) {
        report.stride_class = StrideClass::Irregular;
    } else if (all_unit || nonzero == 0) {
        report.stride_class = nonzero == 0 ? StrideClass::Constant
                                           : StrideClass::Unit;
    } else if (report.stride_conflict) {
        report.stride_class = StrideClass::Conflict;
    } else {
        report.stride_class = StrideClass::Constant;
    }
    return report;
}

} // namespace cyber::uscwm
