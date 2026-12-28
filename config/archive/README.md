# Archived legacy LM Studio configuration (Plan 42 / INV-42-1 / LT-02)

Archived on 2026-12-22 by R43. These files are frozen, read-only historical
artifacts from the pre-cutover LM Studio era. They are NOT active harness
configuration and no production code path may load them by default.

- `lmstudio.toml.archived-20261222` - former `config/lmstudio.toml`
  (route `local-http:lmstudio` on loopback port 1234; 21:00-09:00 quiet hours;
  RX 6600 VRAM/KV guard). Production local inference is `cyber-llama` on
  `http://127.0.0.1:8080/v1` via `config/providers.toml`.
- `lmstudio_mcp.json.archived-20261222` - former `config/lmstudio_mcp.json`
  (MCP launcher with the retired `CYBER_LMSTUDIO_URL` env entry).

Active paths `config/lmstudio.toml` and `config/lmstudio_mcp.json` are absent.
A legacy request for the archived LM Studio config is refused with the typed
status `NODATA:lmstudio-archived`; there is no silent fallback to a default
LM Studio endpoint. Historical receipts under `reports/receipts/` remain
unchanged and read-only for reference.
