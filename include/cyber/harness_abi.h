#ifndef CYBER_HARNESS_ABI_H
#define CYBER_HARNESS_ABI_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
#include <atomic>
#define CYBER_ATOMIC_U64 std::atomic<uint64_t>
extern "C" {
#else
#include <stdatomic.h>
#define CYBER_ATOMIC_U64 _Atomic uint64_t
#endif

/* Packed version: (major << 16) | minor. A client negotiates with
 * cyber_negotiate_abi() before using any other export; a major mismatch is a
 * typed refusal (fail-closed), never a best-effort decode. */
#define CYBER_HARNESS_ABI_VERSION 0x00020000u
#define CYBER_HARNESS_ABI_MAJOR   0x0002u
#define CYBER_HARNESS_ABI_MINOR   0x0000u
/* Same-major compatibility window. A client minor inside [MIN, MAX] is
 * accepted; outside it is refused with CYBER_ABI_EMINOR. */
#define CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR 0x0000u
#define CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR 0x0000u
#define CYBER_SPSC_RING_SLOTS     256u

/* Typed status codes returned by the exported control ABI.
 * Negative values are failures and must never be reported as success. */
typedef enum CyberAbiStatus {
    CYBER_ABI_OK        =  0,
    CYBER_ABI_EINVAL    = -1, /* null/invalid arguments or buffer */
    CYBER_ABI_EBUFFER   = -2, /* output receipt buffer too small */
    CYBER_ABI_EREJECT   = -3, /* structurally valid but unsigned/unauthorized */
    CYBER_ABI_EMALFORMED = -4, /* payload is not a JSON object */
    CYBER_ABI_EMAJOR    = -5, /* client major != server major: refused */
    CYBER_ABI_EMINOR    = -6  /* same major, client minor outside supported window */
} CyberAbiStatus;

/* Result of a negotiation attempt. Filled even when the attempt is refused,
 * so a client learns the supported range instead of guessing it. */
typedef struct CyberAbiNegotiation {
    uint32_t server_major;
    uint32_t server_minor;
    uint32_t min_supported_minor;
    uint32_t max_supported_minor;
} CyberAbiNegotiation;

/* Event kinds for CyberTelemetryFrame::event_kind */
#define CYBER_EVT_PHASE           1u
#define CYBER_EVT_SEAL            2u
#define CYBER_EVT_SABOTAGE_BLOCK  3u
#define CYBER_EVT_MODEL_BEAM      4u
#define CYBER_EVT_BLAST_WAVE      5u
#define CYBER_EVT_MUTATION        6u
#define CYBER_EVT_PLASMA_QUENCH   7u

/* Flag bits for CyberTelemetryFrame::flags */
#define CYBER_FLAG_NODATA         (1u << 0)
#define CYBER_FLAG_QUARANTINE     (1u << 1)
#define CYBER_FLAG_QUIET_HOURS    (1u << 2)
#define CYBER_FLAG_AVX2_PARITY    (1u << 3)
#define CYBER_FLAG_PLASMA_QUENCH  (1u << 4)

typedef struct alignas(64) CyberSessionId {
    char     hns_id[32];        /* "hns_<26-char ULID>" */
    uint8_t  issuer_sha256[32];
} CyberSessionId;

typedef struct alignas(64) CyberTelemetryFrame {
    uint64_t lamport_seq;
    uint64_t ts_ns;
    uint32_t event_kind;        /* PHASE | SEAL | SABOTAGE_BLOCK | MODEL_BEAM | BLAST_WAVE | MUTATION */
    uint32_t source_cid;        /* Dense 32-bit PCSR node ID */
    uint32_t target_cid;
    uint32_t flags;             /* NODATA | QUARANTINE | QUIET_HOURS | AVX2_PARITY | PLASMA_QUENCH */
    int64_t  metric_q16;
    uint64_t payload_offset;    /* Zero-copy offset into shared mmap arena */
    uint32_t payload_len;
    uint32_t crc32c;            /* SSE4.2 hardware CRC32C */
} CyberTelemetryFrame;

/* ---------------------------------------------------------------------------
 * Telemetry flight recorder v2 (Plan 30 §6.10 / REQ-30-35).
 *
 * CyberTelemetryFrame above is the v1 layout and stays byte-for-byte
 * unchanged, so every existing producer/consumer keeps working. The v2 layout
 * is a separate 64-byte type written into the *same* SPSC slots by
 * cyber_ring_push_v2(). A v2 frame is self-describing: its event_kind carries
 * CYBER_EVT_LAYOUT_V2.
 *
 * v1 compatibility contract for a tagged frame:
 *   - lamport_seq  (offset  0) is valid in both layouts;
 *   - ts_ns / ts_mono_ns (offset 8) is the same timestamp field;
 *   - event_kind   (offset 16) is valid after masking CYBER_EVT_KIND_MASK.
 * Every v1 field at offset >= 20 aliases a *different* v2 field, so a v1
 * reader must call cyber_frame_is_v2() first and never decode those fields
 * from a tagged frame. Untagged frames are exactly v1.
 *
 * Typed absence: a v2 numeric field that could not be measured is
 * CYBER_TELEMETRY_U32_NODATA / CYBER_TELEMETRY_U64_NODATA, never a zero.
 * payload_hash_lo == 0 means "no payload hash" (NODATA), not a hash of zero.
 * ------------------------------------------------------------------------- */
#define CYBER_EVT_LAYOUT_V2        0x80000000u
#define CYBER_EVT_KIND_MASK        0x7FFFFFFFu
#define CYBER_TELEMETRY_U32_NODATA 0xFFFFFFFFu
#define CYBER_TELEMETRY_U64_NODATA 0xFFFFFFFFFFFFFFFFull

typedef struct alignas(64) cyber_telemetry_frame_v2 {
    uint64_t lamport_seq;       /* Offset  0: strictly monotonic */
    uint64_t ts_mono_ns;        /* Offset  8 */
    uint32_t event_kind;        /* Offset 16: | CYBER_EVT_LAYOUT_V2 */
    uint32_t phase_id;          /* Offset 20: CPN phase / workflow ID (NODATA => U32 max) */
    uint32_t rss_mib;           /* Offset 24 */
    uint32_t vram_used_mib;     /* Offset 28 */
    uint32_t gpu_temp_deci_c;   /* Offset 32: 725 == 72.5 C (NODATA => U32 max) */
    uint32_t tokens_per_sec_x10;/* Offset 36 */
    uint64_t energy_uj_delta;   /* Offset 40: RAPL microjoules (NODATA => U64 max) */
    uint64_t heap_alloc_count;  /* Offset 48: U19 hot-path alloc telemetry */
    uint64_t payload_hash_lo;   /* Offset 56: low 64 bits of receipt/node SHA-256 */
} cyber_telemetry_frame_v2_t;

typedef struct alignas(64) CyberSpscRing {
    alignas(64) CYBER_ATOMIC_U64 head;  /* Written only by C++ cyberd producer */
    alignas(64) CYBER_ATOMIC_U64 tail;  /* Written only by C# Avalonia consumer */
    CyberTelemetryFrame slots[CYBER_SPSC_RING_SLOTS];
} CyberSpscRing;

typedef struct alignas(16) CyberScreenVertex {
    float    x;
    float    y;
    float    depth;
    uint32_t cid;
} CyberScreenVertex;

#ifdef __cplusplus
static_assert(sizeof(CyberSessionId) == 64, "CyberSessionId must be exactly 64 bytes");
static_assert(alignof(CyberSessionId) == 64, "CyberSessionId must be 64-byte aligned");
static_assert(sizeof(CyberTelemetryFrame) == 64, "CyberTelemetryFrame must be exactly 64 bytes");
static_assert(alignof(CyberTelemetryFrame) == 64, "CyberTelemetryFrame must be 64-byte aligned");
/* SPSC ring header (U10): one cache line per hot cursor, slots on their own
 * line, and every slot exactly one cache line apart. head is written only by
 * the producer, tail only by the consumer, so no line is shared. */
static_assert(alignof(CyberSpscRing) == 64, "CyberSpscRing must be 64-byte aligned");
static_assert(offsetof(CyberSpscRing, head) == 0, "CyberSpscRing head must be at byte 0");
static_assert(offsetof(CyberSpscRing, tail) == 64, "CyberSpscRing head/tail must not share a cache line");
static_assert(offsetof(CyberSpscRing, slots) == 128, "CyberSpscRing slots must start at byte 128");
static_assert(offsetof(CyberSpscRing, slots[1]) - offsetof(CyberSpscRing, slots[0]) == 64,
              "CyberSpscRing slots must be one 64-byte frame apart");
static_assert(sizeof(((CyberSpscRing*)nullptr)->slots[0]) == 64,
              "CyberSpscRing slot payload must be exactly 64 bytes");
static_assert(sizeof(CyberSpscRing) == 128 + CYBER_SPSC_RING_SLOTS * 64,
              "CyberSpscRing is a 128-byte header plus 64-byte slots");

/* Compile-time offset manifest for the v2 flight recorder (Plan 30 §6.10).
 * The C# mirror (gui/avalonia/Interop/NativeInterop.cs) and the JSON manifest
 * in tests/test_abi_schema_evolution.cpp are cross-checked against these. */
static_assert(sizeof(cyber_telemetry_frame_v2_t) == 64, "cyber_telemetry_frame_v2_t must be exactly 64 bytes");
static_assert(alignof(cyber_telemetry_frame_v2_t) == 64, "cyber_telemetry_frame_v2_t must be 64-byte aligned");
static_assert(offsetof(cyber_telemetry_frame_v2_t, lamport_seq) == 0, "v2.lamport_seq must be at offset 0");
static_assert(offsetof(cyber_telemetry_frame_v2_t, ts_mono_ns) == 8, "v2.ts_mono_ns must be at offset 8");
static_assert(offsetof(cyber_telemetry_frame_v2_t, event_kind) == 16, "v2.event_kind must be at offset 16");
static_assert(offsetof(cyber_telemetry_frame_v2_t, phase_id) == 20, "v2.phase_id must be at offset 20");
static_assert(offsetof(cyber_telemetry_frame_v2_t, rss_mib) == 24, "v2.rss_mib must be at offset 24");
static_assert(offsetof(cyber_telemetry_frame_v2_t, vram_used_mib) == 28, "v2.vram_used_mib must be at offset 28");
static_assert(offsetof(cyber_telemetry_frame_v2_t, gpu_temp_deci_c) == 32, "v2.gpu_temp_deci_c must be at offset 32");
static_assert(offsetof(cyber_telemetry_frame_v2_t, tokens_per_sec_x10) == 36, "v2.tokens_per_sec_x10 must be at offset 36");
static_assert(offsetof(cyber_telemetry_frame_v2_t, energy_uj_delta) == 40, "v2.energy_uj_delta must be at offset 40");
static_assert(offsetof(cyber_telemetry_frame_v2_t, heap_alloc_count) == 48, "v2.heap_alloc_count must be at offset 48");
static_assert(offsetof(cyber_telemetry_frame_v2_t, payload_hash_lo) == 56, "v2.payload_hash_lo must be at offset 56");

/* Plan 10 REQ-A10-03: the packed version, the major/minor split and the
 * negotiated compatibility window must agree at compile time. */
static_assert(CYBER_HARNESS_ABI_VERSION ==
                  ((CYBER_HARNESS_ABI_MAJOR << 16) | CYBER_HARNESS_ABI_MINOR),
              "CYBER_HARNESS_ABI_VERSION must be (major << 16) | minor");
static_assert(CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR <= CYBER_HARNESS_ABI_MINOR,
              "server minor must be inside the supported window");
static_assert(CYBER_HARNESS_ABI_MINOR <= CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR,
              "server minor must be inside the supported window");
static_assert(CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR <= CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR,
              "supported minor window must not be inverted");
#endif

uint32_t cyber_abi_version(void);
/* Negotiates a client ABI version against this build. Returns CYBER_ABI_OK when
 * client_major == server major and client_minor is inside the supported window;
 * CYBER_ABI_EMAJOR on a major mismatch, CYBER_ABI_EMINOR on an unsupported
 * same-major minor, and CYBER_ABI_EINVAL for negative/overflowing inputs.
 * `out_negotiation` (optional) is always filled with the server version and
 * window, including on refusal, so a client never has to guess. */
int32_t  cyber_negotiate_abi(int32_t client_major, int32_t client_minor,
                             CyberAbiNegotiation* out_negotiation);
/* Stable typed token for a CyberAbiStatus (never NULL):
 *   OK -> "OK"
 *   EMAJOR -> "NODATA:abi-major-mismatch"
 *   EMINOR -> "NODATA:abi-minor-unsupported"
 *   EMALFORMED -> "NODATA:abi-version-malformed"
 *   EINVAL -> "RED:abi-version-invalid"
 * An unknown status returns "RED:abi-status-unknown". */
const char* cyber_abi_status_token(int32_t status);
/* Negotiates a client descriptor JSON object. Accepted shapes:
 *   {"major":2,"minor":0}
 *   {"abi_major":2,"abi_minor":0}
 *   {"version":"2.0"} or {"version":"0x00020000"} (packed)
 * Missing version fields fail closed with CYBER_ABI_EINVAL and
 * "NODATA:abi-version-field-missing"; a malformed descriptor/version fails
 * with CYBER_ABI_EMALFORMED and "NODATA:abi-version-malformed"; a major
 * mismatch fails with CYBER_ABI_EMAJOR and "NODATA:abi-major-mismatch".
 * `out_status` (optional) receives the typed token; `out_negotiation`
 * (optional) is filled on every parsed attempt including refusals. */
int32_t  cyber_negotiate_abi_json(const char* client_descriptor_json, uint32_t len,
                                  CyberAbiNegotiation* out_negotiation,
                                  char* out_status, uint32_t status_cap);
int32_t  cyber_shm_attach(const char* shm_name, void** out_ring_ptr, uint64_t* out_bytes);
int32_t  cyber_shm_detach(void* ring_ptr, uint64_t bytes);
int32_t  cyber_ring_push(CyberSpscRing* ring, const CyberTelemetryFrame* frame);
int32_t  cyber_ring_pop_batch(CyberSpscRing* ring, CyberTelemetryFrame* out_buf, uint32_t max_frames);

/* v2 flight recorder. cyber_ring_push_v2() stamps CYBER_EVT_LAYOUT_V2 into
 * event_kind and never touches the v1 CRC field. pop_batch_v2() drains the
 * ring and returns only tagged v2 frames (untagged v1 frames are skipped).
 * cyber_frame_is_v2() tells a v1 reader whether a slot is safe to decode as
 * v1. The *_measured helpers implement the typed-absence sentinels. */
int      cyber_frame_is_v2(const CyberTelemetryFrame* frame);
int32_t  cyber_ring_push_v2(CyberSpscRing* ring, const cyber_telemetry_frame_v2_t* frame);
int32_t  cyber_ring_pop_batch_v2(CyberSpscRing* ring, cyber_telemetry_frame_v2_t* out_buf,
                                uint32_t max_frames);
int      cyber_telemetry_u32_measured(uint32_t value);
int      cyber_telemetry_u64_measured(uint64_t value);
int32_t  cyber_kg_blast_radius_avx2(uint32_t root_cid, uint32_t max_hops, uint32_t* out_cids, uint32_t cap);
int32_t  cyber_kg_project_lod_avx2(const float* cam_mat16, uint32_t max_nodes, void* out_screen_verts);
int32_t  cyber_control_submit(const char* signed_cmd_json, uint32_t len, char* out_receipt, uint32_t cap);
int32_t  cyber_tesseract_project_summary(uint32_t target_dim, char* out_json, uint32_t cap);

#ifdef __cplusplus
}
#endif

#endif /* CYBER_HARNESS_ABI_H */
