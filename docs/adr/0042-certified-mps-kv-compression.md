# ADR-0042: Certified Tensor-Train (MPS) Low-Rank KV Compression in `cyber-llama`

## Status

- **Date:** 2026-12-21 (MST)
- **Status:** Accepted (kernel + tests landed in sibling; self-check/wiring Wave 12)
- **Deciders:** Inference / Metrology
- **Extends:** `ADR-0036`, `ADR-0039`, `ADR-0041`

## Context

`cyber-llama` has bit-exact `CKV2` byte compression (`ADR-0036`) and long-horizon KV management, but no lossy low-rank float KV representation with an explicit error certificate. `R53b` specifies `TKVC` with TT/MPS bounds and ordering receipts.

## Options considered

1. **Deterministic rank-`r` factor/TT compression with exact Frobenius residual + self-describing wire format (chosen).** Deterministic seeded power iteration on the smaller Gram matrix; choose smallest rank satisfying `max_rel_error`; fail closed (`-3`) if unmet or store raw lossless fallback; FNV-1a checksum rejects tamper/truncation.
2. **Silent lossy quantization.** Rejected — violates no-claim-without-bound and tamper discipline.
3. **Only bit-exact CKV2.** Retained as default for integrity-critical paths; MPS is an opt-in additional codec for float blocks.

## Decision

Add `cyber_llama::mps` module (`include/cyber_llama/mps_kv.hpp`, `src/cyber/mps_kv.cpp`, `tests/cyber/test_mps_kv.cpp`):
- `mps_kv_compress(block, tokens, dim, cfg, out, stats)` / `mps_kv_decompress(wire, len, out, ...)`.
- API validates config, rejects NaN/Inf (`-2`), enforces `rel_frobenius_error <= max_rel_error` (`-3` otherwise), raw fallback optional, 32-byte LE header (`MPSK`, v1, codec, dims, rank, payload size, FNV-1a), execution class `"CLASSICAL-ANALOG:tt-svd-kv"`.
- Not a replacement for CKV2; reachable via self-check/tests and opt-in hook.

## Consequences

- **Positive:** Explicit compression/error tradeoff with independent checksum and bound; deterministic; classical only.
- **Negative:** Lossy; rank is ordering-dependent (ordering receipt required for production claims); not yet in server request path.
- **Backout:** Keep `CKV2`; do not enable MPS hook; no ABI v7 symbol changes required.

## Evidence

- `include/cyber_llama/mps_kv.hpp`, `src/cyber/mps_kv.cpp`, `tests/cyber/test_mps_kv.cpp` (`SUMMARY: 500 passed, 0 failed`, ~2ms).
- `src/CMakeLists.txt` registers `cyber/mps_kv.cpp`.
- Research: `R53b` N7; Plan 44 `REQ-44-06`.
