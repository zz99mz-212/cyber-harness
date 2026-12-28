# ADR-0045: Classical Tensor-Train/MPS Compression and Braid-Invariant Fingerprints

- **Date:** 2026-12-22
- **Status:** Accepted (kernels + tests observed; production KV/provenance wiring and live receipts pending)
- **Deciders:** Architecture / Cognition / Metrology
- **Confidence:** medium
- **Supersedes:** none (Plan 13 `M13-04`/`M13-05`; coordinates Plan 44 MPS-KV and ADR-0042)

## Context

Plan `13` (`13-FRONTIER-SUBSTRATE-HDC-SDM-TENSOR-AND-TOPOLOGICAL-MEMORY.md`) tasks `M13-04` and `M13-05` require two classical primitives: a tensor-train/MPS compressor with an explicit error bound (also the harness-side companion to Plan 44's MPS-KV option / ADR-0042), and a braid/knot provenance fingerprint that is a comparable-bytes alternative to a SHA-256 digest. Both must be deterministic, CPU-only, fail-closed on malformed input, and free of quantum-speedup claims. Without them, MPS-KV error bounds would be asserted rather than checked and the braid anchor would remain a research sketch.

## Options considered

1. **Implement TT-SVD and braid invariants as self-contained deterministic C++23 kernels (chosen).** Analytic truncation bound stored separately from any measured error; Garside normal form + Alexander polynomial via reduced Burau; fixed 32-byte fingerprint compared at equal bytes to a SHA-256 baseline.
2. **Rely on a third-party tensor library / hash-only provenance.** Rejected — breaks hermetic C++23 control plane and leaves provenance topology unmeasured.
3. **Defer both tasks.** Rejected — leaves `REQ-77`/`KG-A13-05` and topological provenance without an executable primitive.

## Decision

- `cyber::tt` in `include/cyber/tensor_train.hpp` and `src/cognitive/tensor_train.cpp` provides dense tensor validation/reshape/Frobenius norm, one-sided Jacobi SVD spectrum and rank truncation, int8 quantization, and `TensorTrain` TT-SVD compression with an analytic Frobenius truncation bound (`analytic_bound` is not a measured claim), hard caps (`kMaxRankCap=64`, `kMaxDims=8`, `kMaxDenseElements=1<<20`) and typed `TtStatus` failures. It is tagged `classical_cpu_deterministic` and `no_quantum_speedup_claimed`.
- `cyber::braid` in `include/cyber/braid_invariant.hpp` and `src/cognitive/braid_invariant.cpp` provides braid-word validation with strand/word caps, Garside left normal form, Alexander polynomial via the reduced Burau representation with degree/overflow caps, and a fixed 32-byte fingerprint over the canonical normal form + normalized polynomial (equal bytes to a SHA-256 baseline), all fail-closed with `BraidStatus`.
- Production integration (MPS/CKV3 codec choice, braid provenance anchor in receipts) is gated by matched controls and remains `TARGET`; the bounded classical MPS-KV/CKV2 seam probe is `include/cyber/frontier_mps_kv_seam.hpp` (`src/cognitive/frontier_mps_kv_seam.cpp`, `tests/test_frontier_mps_kv_seam.cpp`) and reports a typed `NODATA` gap receipt where the production hook is absent; no `GREEN` capability claim is made here.

## Consequences

- **Positive:** MPS error bounds are checkable against measured reconstruction error; braid provenance beats a sorted-hash baseline on swap/reorder fixtures in the unit suite; both kernels are portable scalar C++23 with explicit caps.
- **Negative:** TT-SVD is limited to small/medium unfoldings; braid fingerprinting is capped to small strand/word sizes and is not a general knot classifier; live end-to-end wiring and receipts are still pending.
- **Backout:** Keep the kernels as diagnostics and fall back to lossless CKV2/SHA-256 provenance; remove the MPS-KV option without changing storage or ABI.

## Evidence

- `include/cyber/tensor_train.hpp`, `src/cognitive/tensor_train.cpp`, `tests/test_tensor_train.cpp`. Local observed run: `./build/test_tensor_train` → `114 passed, 0 failed`, rc 0 (includes analytic-bound and no-quantum-claim receipt lines).
- `include/cyber/braid_invariant.hpp`, `src/cognitive/braid_invariant.cpp`, `tests/test_braid_invariant.cpp`. Local observed run: `./build/test_braid_invariant` → `584 passed, 0 failed`, rc 0 (tamper comparison vs sorted-hash baseline).
- `include/cyber/frontier_mps_kv_seam.hpp`, `src/cognitive/frontier_mps_kv_seam.cpp`, `tests/test_frontier_mps_kv_seam.cpp`.
- Plans: `plans/plans/13-FRONTIER-SUBSTRATE-HDC-SDM-TENSOR-AND-TOPOLOGICAL-MEMORY.md`, `plans/plans/44-FRONTIER-PHYSICS-GROUNDED-CONTROL-ENGINE.md` (`REQ-44-06`), ADR-0042.
- Live wiring and SHA-bound receipts remain `TARGET` / `NODATA:not-verified-in-this-recon`.
