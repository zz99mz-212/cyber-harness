# ADR-0004: No global `-mavx2`; per-function targets plus runtime attestation

- **Date:** 2026-12-20
- **Status:** Accepted
- **Confidence:** high
- **Supersedes:** none

## Context

The shipped build must run on the AVX2 baseline and still exploit AVX-512 or
FMA when the host really has them, without a second binary and without lying
about the hardware. The `Makefile` baseline (`CXXFLAGS`) deliberately carries
**no** `-mavx2`/`-mfma`: SIMD kernels declare their own
`__attribute__((target("avx2,fma")))` (for example `src/cognitive/hdc_kernels.cpp`
`CYBER_HDC_AVX2`, `src/metrology/minimax_gan.cpp`, `src/surfaces/harness_abi.cpp`,
`src/cognitive/frontier_wilson.cpp`), and `include/cyber/hardware.hpp` provides
`detect_hardware()`, the `IsaRung` ladder and `dispatch_kernel()` to select a
rung at runtime. A global flag would let the compiler emit AVX2 anywhere,
including in the scalar fallback, and would crash on a lesser host.

## Options considered

1. **Per-function target + runtime dispatch** - one binary, honest ladder.
2. **Global `-mavx2`** - simpler, but removes the scalar fallback and the
   runtime attestation.
3. **Separate binaries per ISA** - correct but multiplies build and test cost.
4. **No SIMD** - leaves large performance on the table.

## Decision

The compile baseline stays generic. SIMD lives in **per-function target
clones** beside a scalar or lower-rung path, and the selection is made by
runtime attestation (`detect_hardware()` -> `dispatch_kernel()`), never by a
compile-time assumption. A non-AVX2 host is a typed
`NODATA:unsupported-baseline`, not a crash or a silent scalar claim.

## Consequences

- **Positive:** one binary, monotone ISA ladder, scalar and AVX2 paths coexist
  and are testable against each other.
- **Negative:** kernels need explicit clones and dispatch bookkeeping; the
  compiler cannot auto-vectorize across a translation unit.
- **Backout:** a global flag would require dropping the scalar fallback and
  would break the attestation; not acceptable.

## Evidence

`Makefile` (`CXXFLAGS`); `src/cognitive/hdc_kernels.cpp`;
`src/metrology/minimax_gan.cpp`; `src/surfaces/harness_abi.cpp`;
`include/cyber/hardware.hpp` (`IsaRung`, `detect_hardware`, `dispatch_kernel`);
`AGENTS.md` §3.
