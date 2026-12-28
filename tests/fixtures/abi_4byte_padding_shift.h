// tests/fixtures/abi_4byte_padding_shift.h
//
// Deliberately WRONG ABI layout: the CW_30_35 negative-control fixture.
//
// CyberTelemetryFramePadded mirrors the field order of CyberTelemetryFrame
// (include/cyber/harness_abi.h) except that one extra 4-byte word is inserted
// after event_kind. Everything after it moves by four bytes while the total
// size stays exactly 64, so a gate that only checked sizeof/alignof would
// silently pass. The manifest gate compares offsetof against the golden table
// and MUST reject this layout.
//
// Included from a scratch build of tests/test_abi_schema_evolution.cpp only.
// It never replaces include/cyber/harness_abi.h and is never included by
// shipped code.

#pragma once

#include <cstddef>
#include <cstdint>

struct alignas(64) CyberTelemetryFramePadded {
    std::uint64_t lamport_seq;
    std::uint64_t ts_ns;
    std::uint32_t event_kind;
    std::uint32_t injected_pad_4bytes;  // the shift: canonical source_cid lives here
    std::uint32_t source_cid;
    std::uint32_t target_cid;
    std::uint32_t flags;
    std::uint64_t metric_q16;
    std::uint64_t payload_offset;
    std::uint32_t payload_len;
    std::uint32_t crc32c;
};

static_assert(sizeof(CyberTelemetryFramePadded) == 64,
              "the violating fixture must keep sizeof == 64 (offset-only drift)");
static_assert(alignof(CyberTelemetryFramePadded) == 64,
              "the violating fixture keeps the canonical 64-byte alignment");
static_assert(offsetof(CyberTelemetryFramePadded, source_cid) == 24,
              "the violating fixture must shift source_cid from 20 to 24");
static_assert(offsetof(CyberTelemetryFramePadded, target_cid) == 28,
              "the violating fixture must shift target_cid from 24 to 28");
