#pragma once

/* ============================================================================
 * parity_only graveyard - compiled prior of empirically rejected kernels
 * (Plan 30 §2.2 item 5, §2.3 empirical HPC loss & win ledger, §13.2 kill lines).
 *
 * Why this exists: the autonomous optimization loop (W3 tournaments, Wave 7
 * SIMD work) must never waste a cycle re-discovering a regression that was
 * already measured on the target host (Ryzen 7 2700X, 8C/16T Zen+, AVX2+FMA).
 * Every entry below is a mechanism that was measured against its matched
 * control, failed its pre-registered kill line, and is therefore retired to
 * `parity_only` - it may still be compiled for bit-parity oracles, but it is
 * never selected as a speedup.
 *
 * Honesty rules for this table:
 *   - `measured_value` is a documented measurement, never an invented number.
 *     When a source publishes a range, the entry stores the *most favourable*
 *     endpoint (the value that is hardest to retire on), so a retire verdict
 *     cannot hinge on picking the worst sample.
 *   - When a source publishes only a bound ("< 1.0x"), the entry stores the
 *     bound's extreme admissible double (see `atomic-fetch-sub-kahn`) and says
 *     so in its description - it does not pretend to a precise measurement.
 *   - `control_value` is the matched classical control (1.0 == serial/parity).
 *   - `kill_line` is the pre-registered threshold: a mechanism whose measured
 *     speedup is below it is retired. Plan 30 §2.3's HARD LOSS verdicts imply
 *     the 1.0x parity floor; the HDC pre-filter carries §13.2's explicit 1.15x.
 *   - `is_retired()` is a *prior* for ideation, never a judge: a fresh
 *     measurement with a receipt may always re-open an entry (recorded in
 *     `retire_reason` / the evidence path).
 *
 * Lookup is a constexpr open-addressing hash table (FNV-1a 64 over the id),
 * so `is_retired(id)` / `find_entry(id)` are O(1) expected time, and
 * `static_assert(is_retired("..."))` is usable at compile time.
 * ========================================================================== */

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace cyber::parity {

/* One retired mechanism. Plain literal type: constexpr-constructible and
 * trivially copyable so the whole registry can live in .rodata. */
struct RetiredMechanism {
    std::string_view id;            // stable lookup key (kebab-case)
    std::string_view description;   // what was measured, incl. documented range/bound
    double           measured_value; // documented speedup vs control (see table)
    double           control_value;  // matched classical control (1.0 == parity)
    double           kill_line;      // pre-registered retire threshold
    std::string_view unit;           // measurement unit ("speedup-x")
    std::string_view evidence_path;  // Plan 30 section or measured report
    std::string_view retire_reason;  // why it is banned + what may re-open it

    /* A retired mechanism is only legitimate if it actually lost. */
    [[nodiscard]] constexpr bool below_kill_line() const noexcept {
        return measured_value < kill_line;
    }
};

/* Hard cap on registry size: keeps the hash table a fixed .rodata object and
 * makes the bound a compile-time invariant instead of a runtime assumption. */
inline constexpr std::size_t kMaxRetiredMechanisms = 64;

/* Sorted by id (deterministic order; tests enforce it). */
inline constexpr std::array<RetiredMechanism, 6> kRetiredMechanisms{{
    {
        /* Plan 30 §2.3: atomic fetch_sub parallel Kahn was "< 1.0x" (slower
         * than serial). The source publishes only the strict bound, so the
         * stored value is the largest double strictly below 1.0
         * (0x1.fffffffffffffp-1): the most favourable value consistent with
         * the documented measurement, never a fabricated exact ratio. */
        "atomic-fetch-sub-kahn",
        "Atomic fetch_sub parallel Kahn topological sort (tess-dagsched); Plan 30 §2.3 "
        "records only '< 1.0x', stored as the largest double below 1.0",
        0x1.fffffffffffffp-1, 1.0, 1.0, "speedup-x",
        "plans/plans/30-COMPLETE-FREEDOM-END-TO-END-V1-UPGRADE-AND-FRONTIER-ARCHITECTURE.md §2.3",
        "HARD LOSS: do not parallelize fine-grained DAG topological ordering; keep Kahn serial. "
        "Re-open only with a receipt showing >= 1.15x on the target host",
    },
    {
        /* Plan 30 §2.3: AVX2 gather on frontier/CSR and AoS-gather FNV-1a32
         * measured 0.39x-0.76x; the best endpoint 0.76x is stored. */
        "avx2-gather-csr",
        "AVX2 gather on frontier / CSR traversal and AoS-gather FNV-1a32 (documented range "
        "0.39x-0.76x; best endpoint stored)",
        0.76, 1.0, 1.0, "speedup-x",
        "plans/plans/30-COMPLETE-FREEDOM-END-TO-END-V1-UPGRADE-AND-FRONTIER-ARCHITECTURE.md §2.3",
        "HARD LOSS: AVX2 lacks scatter and CSR traversal is memory-bound; use scalar contiguous "
        "SoA. Re-open only with a receipt showing >= 1.15x on the target host",
    },
    {
        /* Plan 30 §2.3: FWHT-128 AVX2 measured 0.64x on small payloads (the
         * ragged short-string FNV-1a row measured 0.87x). */
        "fwht128-avx2-small",
        "FWHT-128 AVX2 on small payloads (ragged short-string FNV-1a measured 0.87x)",
        0.64, 1.0, 1.0, "speedup-x",
        "plans/plans/30-COMPLETE-FREEDOM-END-TO-END-V1-UPGRADE-AND-FRONTIER-ARCHITECTURE.md §2.3",
        "LOSS: banned for small/ragged payloads; use scalar below the L1d crossover threshold. "
        "Re-open only with a receipt showing >= 1.15x on the target host",
    },
    {
        /* Plan 30 §13.2 kill line #2: retire if recall drops > 0.01 or speedup
         * < 1.15x. Measured 2026-12-15: end-to-end ON/OFF 0.59x on the parent
         * rerun (0.79x in the lane run), prefilter-only 0.72x, recall delta
         * 0.0000. Root cause: HnswIndex::search has no candidate-mask hook, so
         * the shortlist cannot prune traversal. */
        "hdc-prefilter-hnsw",
        "10k-bit AVX2 binary HDC coarse pre-filter in front of HNSW (L7.3); end-to-end ON/OFF "
        "0.59x parent rerun (0.79x lane run), prefilter-only 0.72x, recall delta 0.0000",
        0.59, 1.0, 1.15, "speedup-x",
        "/tmp/opencode/reports/hnsw_recall_e2e.md; tests/test_hnsw_recall.cpp",
        "Plan 30 §13.2: retire if end-to-end speedup < 1.15x; recall is preserved so the loss is "
        "pure added work. Re-open only after HnswIndex::search gains a candidate-mask hook "
        "(search_subset) and a cheaper partial-distance kernel, then re-measure",
    },
    {
        /* Plan 30 §2.3: exact-order parallel Kahn measured 0.0005x-0.0053x
         * (190x-2000x slower); the best endpoint 0.0053x is stored. */
        "parallel-kahn-toposort",
        "Exact-order parallel Kahn topological sort on the target Zen+ host (documented range "
        "0.0005x-0.0053x, i.e. 190x-2000x slower; best endpoint stored)",
        0.0053, 1.0, 1.0, "speedup-x",
        "plans/plans/30-COMPLETE-FREEDOM-END-TO-END-V1-UPGRADE-AND-FRONTIER-ARCHITECTURE.md §2.3",
        "HARD LOSS: keep SessionDag/MAG Kahn strictly serial O(V log V + E). Re-open only with "
        "a receipt showing >= 1.15x on the target host",
    },
    {
        /* Plan 30 §2.3: SMT sibling scheduling for AVX2 workers measured 0.63x. */
        "smt-sibling-avx2",
        "SMT sibling scheduling for AVX2 workers",
        0.63, 1.0, 1.0, "speedup-x",
        "plans/plans/30-COMPLETE-FREEDOM-END-TO-END-V1-UPGRADE-AND-FRONTIER-ARCHITECTURE.md §2.3",
        "HARD LOSS: LaneDirective pins AVX2 workers to physical cores only (PrioClass separate "
        "from PhysicalCoreId). Re-open only with a receipt showing >= 1.15x on the target host",
    },
}};

static_assert(kRetiredMechanisms.size() <= kMaxRetiredMechanisms,
              "parity graveyard exceeds kMaxRetiredMechanisms; raise the bound deliberately");

namespace detail {

/* FNV-1a 64 over the id: constexpr, dependency-free, and stable across builds
 * (the lookup key must not change when the compiler changes). */
inline constexpr std::uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
inline constexpr std::uint64_t kFnvPrime       = 1099511628211ULL;

constexpr std::uint64_t id_hash(std::string_view id) noexcept {
    std::uint64_t h = kFnvOffsetBasis;
    for (const char c : id) {
        h ^= static_cast<std::uint64_t>(static_cast<unsigned char>(c));
        h *= kFnvPrime;
    }
    return h;
}

/* Power-of-two slot count, at least 2x the hard cap so linear probing always
 * terminates with a load factor <= 0.5. */
inline constexpr std::size_t kGraveyardSlots = 128;
static_assert(kGraveyardSlots >= 2 * kMaxRetiredMechanisms, "load factor would exceed 0.5");
static_assert((kGraveyardSlots & (kGraveyardSlots - 1)) == 0, "slot count must be a power of two");

struct Slot {
    std::uint64_t          hash{0};
    const RetiredMechanism* entry{nullptr};
};

constexpr std::array<Slot, kGraveyardSlots> build_table() noexcept {
    std::array<Slot, kGraveyardSlots> table{};
    for (const RetiredMechanism& e : kRetiredMechanisms) {
        const std::uint64_t h   = id_hash(e.id);
        std::size_t         pos = static_cast<std::size_t>(h) & (kGraveyardSlots - 1);
        while (table[pos].entry != nullptr) {
            pos = (pos + 1) & (kGraveyardSlots - 1);
        }
        table[pos] = Slot{h, &e};
    }
    return table;
}

inline constexpr std::array<Slot, kGraveyardSlots> kTable = build_table();

} // namespace detail

/* O(1) expected-time constexpr lookup. Returns nullptr when the id is not in
 * the graveyard (including every verified WIN). */
[[nodiscard]] constexpr const RetiredMechanism* find_entry(std::string_view id) noexcept {
    const std::uint64_t h   = detail::id_hash(id);
    std::size_t         pos = static_cast<std::size_t>(h) & (detail::kGraveyardSlots - 1);
    for (std::size_t probes = 0; probes < detail::kGraveyardSlots; ++probes) {
        const detail::Slot& slot = detail::kTable[pos];
        if (slot.entry == nullptr) return nullptr;
        if (slot.hash == h && slot.entry->id == id) return slot.entry;
        pos = (pos + 1) & (detail::kGraveyardSlots - 1);
    }
    return nullptr;
}

[[nodiscard]] constexpr bool is_retired(std::string_view id) noexcept {
    return find_entry(id) != nullptr;
}

/* A graveyard entry is well formed only if it names itself, cites evidence and
 * carries a real kill line. */
[[nodiscard]] constexpr bool is_well_formed(const RetiredMechanism& e) noexcept {
    return !e.id.empty() && !e.description.empty() && !e.unit.empty() &&
           !e.evidence_path.empty() && !e.retire_reason.empty() && e.control_value > 0.0 &&
           e.kill_line > 0.0;
}

/* Validates an arbitrary graveyard array. Returns an empty view when the array
 * is sound, otherwise the id of the first offending entry (the negative
 * control: an entry with measured_value >= kill_line is rejected here). */
template <std::size_t N>
[[nodiscard]] constexpr std::string_view
validate_graveyard(const std::array<RetiredMechanism, N>& entries) noexcept {
    for (std::size_t i = 0; i < N; ++i) {
        const RetiredMechanism& e = entries[i];
        if (!is_well_formed(e)) return e.id.empty() ? std::string_view{"<empty-id>"} : e.id;
        for (std::size_t j = 0; j < i; ++j) {
            if (entries[j].id == e.id) return e.id; // duplicate id
        }
        if (!e.below_kill_line()) return e.id; // measured >= kill line
    }
    return {};
}

/* The compiled registry must validate at compile time. */
[[nodiscard]] constexpr std::string_view validate_graveyard() noexcept {
    return validate_graveyard(kRetiredMechanisms);
}

static_assert(validate_graveyard().empty(),
              "parity graveyard contains a kill-line breach, duplicate id or malformed entry");

} // namespace cyber::parity
