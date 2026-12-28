# ADR-0040: Quiet-Hours Development Toggle (Explicit On/Off Switch) for Model Work

## Status

- **Date:** 2026-12-21 (MST)
- **Status:** Accepted
- **Deciders:** Operator / Inference & Control
- **Confidence:** high (mechanism implemented and unit-tested across `cyber-llama` and `cyber-harness`; live Vulkan v7 receipts pending)
- **Extends:** `ADR-0039`

## Context

`ADR-0039` / Plan 42 made local RX 6600 inference fail-closed during quiet hours
(`21:00–09:00` local) with `NODATA:local-model-forbidden-quiet-hours`, and allowed only a
per-invocation override (`--force-hour` / `CYBER_LLAMA_ALLOW_SLEEP_WINDOW=1`, reason
`OK:sleep-window-override`). The operator needs to work on the model through the night while
keeping the default fail-closed and making the exception explicit and reversible.

## Options considered

1. **Explicit, auditable on/off state file + per-process env override + launcher flags (chosen).**
   Default remains fail-closed. A single toggle script writes a mode-600 state file; every gate
   (`cyber_llama_check_sleep_window`, `VulkanContinuousScheduler`, `hybrid_model_router`,
   launchers) reads the same toggle and emits distinct reason `OK:dev-mode`. Per-process
   `CYBER_LLAMA_DEV_MODE=0` can force OFF even when the file is ON.
2. **Weaken the default quiet window or add a silent implicit bypass.** Rejected — destroys the
   fail-closed thermal/quiet-hours guard and hides why a run was admitted.
3. **Only an environment variable per process.** Rejected as insufficient for an "on and off"
   switch across server, benchmarks, and harness processes; kept as an explicit per-process
   override layered on the state file.

## Decision

Implement a persistent development toggle with fail-closed default:

- State file: `${CYBER_LLAMA_DEV_MODE_FILE:-$HOME/.config/cyber-llama/dev_mode}`,
  first line `ON|OFF <UTC timestamp> <reason>`, mode 600.
- Toggle script: `cyber-llama/scripts/cyber_llama_dev_mode.sh on|off|status|toggle`
  (wrapper `cyber-harness/scripts/cyber_llama_dev_mode.sh`).
- Precedence: explicit env `CYBER_LLAMA_DEV_MODE=1|on|true|yes` (or `0|off|false|no` to force
  off) > persistent state file. Absent/OFF file + unset env => fail-closed.
- Gate behavior inside quiet hours:
  - dev mode ON -> rc `0`, reason **`OK:dev-mode`**;
  - legacy override (`force_override != 0` or `CYBER_LLAMA_ALLOW_SLEEP_WINDOW=1`) -> rc `0`,
    reason `OK:sleep-window-override`;
  - otherwise -> rc `-7`, reason `NODATA:local-model-forbidden-quiet-hours`.
- `cyber-llama` scheduler, `hybrid_model_router`, `launch_cyber_llama_server.sh`, and
  `run_cyber_llama_5model_bench.sh` honor the same toggle; launchers also accept `--dev-mode`
  for a single invocation.
- Tests point `CYBER_LLAMA_DEV_MODE_FILE` at an absent path so an operator's ON toggle cannot
  corrupt fail-closed test expectations.

## Consequences

- **Positive:** Operator can keep progressing through the night with one explicit switch;
  audit trail distinguishes dev-mode from one-shot override; defaults remain fail-closed;
  no secrets or privileges involved.
- **Negative:** A forgotten ON toggle allows quiet-hour GPU use until switched off; mitigated
  by mode-600 timestamped state file, `status` command, distinct receipt reason, and docs.
- **Backout:** `cyber_llama_dev_mode.sh off` (or delete the state file); code path falls back
  to fail-closed with no rebuild.

## Evidence

- Code: `cyber-llama/src/cyber_llama_ext.cpp` (`cyber_llama_check_sleep_window`),
  `cyber-llama/src/cyber/vulkan_scheduler.cpp`, `cyber-llama/include/cyber_llama_ext.h`,
  `cyber-harness/src/control/hybrid_model_router.cpp`, `cyber-harness/include/cyber/hybrid_model_router.hpp`.
- Scripts: `cyber-llama/scripts/cyber_llama_dev_mode.sh`,
  `cyber-llama/scripts/launch_cyber_llama_server.sh`,
  `cyber-harness/scripts/bench/run_cyber_llama_5model_bench.sh`.
- Tests: `cyber-llama/tests/cyber/test_looped_transformer.cpp` (env + file ON/OFF + env=0 override),
  `cyber-llama/tests/cyber/test_cyber_llama_suite.cpp`, `cyber-llama/tests/cyber/test_vulkan_scheduler.cpp`,
  `cyber-harness/tests/test_hybrid_model_router.cpp` (`test_quiet_hours_dev_mode_toggle`).
- Docs: `cyber-harness/docs/OPERATIONS.md` ("Quiet hours and the development toggle").
