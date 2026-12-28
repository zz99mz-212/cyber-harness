# ADR-0029: Frontier CPU-Native Physics/Math Kernels & Sibling C++23 Direct Ingests

## Status

- **Status:** Accepted (2026-12-21)

## Context

Five pre-existing frontier modules violated ADR-0004 via compile-time `#if defined(__AVX2__)`, dropping silently to scalar in standard builds. Meanwhile, classical CPU-native mathematical kernels (low-rank density-matrix entropy, multi-time Cesàro CTQW, `dSB`/`HbSB`/`HoSB`, `BAOAB-BSVGD`, collisional Landau `(z,v)`, exact sheaf dual certificates + incremental Mayer–Vietoris + advisory `Sheaf-ADMM`, Lyndon log-sig, BBP/MP, `Sequential-EDFL`, `FWHT`, Fisher–Rao `OMD`, Lorentz `ℍ^{15}_κ` `HS-DTE`) and battle-tested C++23 sibling headers (`syntergic_gateway`, `Spectral-Stream-LLM-Engine-`, `opencode-New-Horizons`) solve concrete harness bottlenecks natively on AVX2 CPUs.

## Decision

1. Enforce strict ADR-0004 runtime CPUID dispatch (`__attribute__((noinline, target("avx2,fma")))` + scalar oracle, zero global `-mavx2` and zero `#if defined(__AVX2__)` across all of `src/`).
2. Implement and wire live (zero dead code, matched classical controls, falsifiable kill lines): `frontier_dm_vne`, `frontier_sb_qubo`, Cesàro `frontier_ctqw`, `BAOAB-BSVGD` in `multihop_synthesis`, collisional Landau `(z,v)` with `2×` recurrence guard in `frontier_plasma`, `WorkspaceSheaf` dual certs + incremental seam + advisory `Sheaf-ADMM`, `frontier_planner` (Lyndon log-sig, BBP/MP, `Sequential-EDFL`, `FWHT`, Fisher–Rao `OMD`), and `frontier_lorentz_index`.
3. Directly ingest header-only C++23 primitives: `coverage_stop.hpp` (5-state Chapman/Good-Turing/Beta-binomial/e-process), `conformal_q32.hpp` (exact `__uint128_t` Q32.32 split-conformal + AURC + contradiction quarantine), `ccx_pool.hpp` (Zen+ CCX L3-aware zero-alloc pool), and `scanner_gate.hpp` (O(1) bitmask KG write-contract gate).
4. Wire `sbom_cve_ac.cpp` into `airlock.cpp` via `ac_has_secret_shape()` and `sheaf_efe_forager.cpp` into `fog_context.cpp`, keeping zero-claim discipline (no quantum speedup, physical time-crystal, or plasma-on-text claims).

## Consequences

All SIMD kernels execute real AVX2/FMA instructions at runtime on capable hosts while preserving exact scalar portability; every frontier engine has a live production call path, differential tests, and falsifiable kill criteria.

## Evidence

- `include/cyber/frontier_dm_vne.hpp`
- `include/cyber/frontier_sb_qubo.hpp`
- `include/cyber/frontier_lorentz_index.hpp`
- `include/cyber/coverage_stop.hpp`
- `include/cyber/conformal_q32.hpp`
- `include/cyber/ccx_pool.hpp`
- `include/cyber/scanner_gate.hpp`
