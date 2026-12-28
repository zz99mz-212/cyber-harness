#pragma once

/*
 * Plan 19 §7.3 bytes/day budget accounting.
 *
 * The formula is the plan's model, evaluated from measured components only:
 *
 *   gross = changed_source_bytes * hash_parse_passes
 *         + new_unique_chunk_bytes
 *         + ledger_growth_bytes
 *         + retained_generation_bytes
 *   net   = max(0, gross - gc_reclaimed_bytes)
 *   bytes_per_day = net * 86400 / window_seconds
 *
 * `window_seconds` is the measured interval the inputs cover.  Passing 86400
 * evaluates a one-pass-per-day workload; passing the measured wall seconds
 * evaluates the continuous rate observed during a campaign.  A zero window or
 * missing source baseline is a typed NODATA, never a zero-filled PASS.
 *
 * The 1 % of source size/day ceiling is MODEL, not an asserted achievement:
 * `ceiling_state` reports UNDER/OVER against that model and is labelled.
 */

#include <cstdint>
#include <string>

namespace cyber::workspace {

struct BytesPerDayInputs {
    uint64_t changed_source_bytes        = 0;
    uint64_t hash_parse_passes           = 1;
    uint64_t new_unique_chunk_bytes      = 0;
    uint64_t ledger_growth_bytes         = 0;
    uint64_t retained_generation_bytes   = 0;
    uint64_t gc_reclaimed_bytes          = 0;
    uint64_t source_bytes                = 0;  /* total source baseline */
    uint64_t window_seconds              = 0;  /* measured interval; 86400 = per day */
};

struct BytesPerDayReport {
    uint64_t    gross_bytes                  = 0;
    uint64_t    net_bytes                    = 0;
    double      bytes_per_day                = 0.0;
    double      source_fraction_per_day      = 0.0;
    bool        under_model_one_percent      = false;
    std::string state;        /* MEASURED:bytes-per-day | NODATA:<reason> */
    std::string ceiling_state; /* UNDER:model-1pct | OVER:model-1pct | NODATA:<reason> */
};

inline uint64_t sat_add_u64(uint64_t a, uint64_t b) noexcept {
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

inline uint64_t sat_mul_u64(uint64_t a, uint64_t b) noexcept {
    if (a != 0 && b > UINT64_MAX / a) return UINT64_MAX;
    return a * b;
}

inline BytesPerDayReport account_bytes_per_day(const BytesPerDayInputs& in) {
    BytesPerDayReport out;
    uint64_t gross = sat_mul_u64(in.changed_source_bytes, in.hash_parse_passes);
    gross = sat_add_u64(gross, in.new_unique_chunk_bytes);
    gross = sat_add_u64(gross, in.ledger_growth_bytes);
    gross = sat_add_u64(gross, in.retained_generation_bytes);
    out.gross_bytes = gross;
    out.net_bytes = gross > in.gc_reclaimed_bytes ? gross - in.gc_reclaimed_bytes : 0;

    if (in.window_seconds == 0) {
        out.state = "NODATA:window-missing";
        out.ceiling_state = "NODATA:window-missing";
    } else {
        const long double per_day =
            static_cast<long double>(out.net_bytes) * 86400.0L /
            static_cast<long double>(in.window_seconds);
        out.bytes_per_day = static_cast<double>(per_day);
        out.state = "MEASURED:bytes-per-day";
    }
    if (in.source_bytes == 0) {
        out.ceiling_state = "NODATA:source-bytes-missing";
    } else if (in.window_seconds != 0) {
        out.source_fraction_per_day =
            out.bytes_per_day / static_cast<double>(in.source_bytes);
        out.under_model_one_percent =
            static_cast<long double>(out.bytes_per_day) <=
            static_cast<long double>(in.source_bytes) / 100.0L;
        out.ceiling_state = out.under_model_one_percent ? "UNDER:model-1pct"
                                                        : "OVER:model-1pct";
    }
    return out;
}

} // namespace cyber::workspace
