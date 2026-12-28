# sql/migrations - versioned SQLite migrations

Every file is a self-contained, idempotent migration: `CREATE ... IF NOT EXISTS`
inside one `BEGIN IMMEDIATE; ... COMMIT;`, ending with `PRAGMA user_version = N`.
Re-applying a file is a no-op. Downgrades are refused by the *applier*, never by
the SQL text (a `.sql` file happily overwrites a higher `user_version`; see
`tests/test_migrations.cpp` leg E).

## Inventory

`MIGRATIONS.tsv` is the manifest: `file <TAB> target_db <TAB> target_user_version
<TAB> sha256`. The sha256 is the only accepted content identity. An applier MUST
refuse a file whose digest differs:

    NODATA:migration-checksum-mismatch:<file>

`target_db` comes from the file header when the file names a path, otherwise from
the shipped default (`architecture_ledger.db` is pinned by
`src/control/research_phase.cpp`). `NODATA:target-db-unspecified` means the file
names no path and no shipped code pins one.

| file | target db | user_version |
|---|---|---|
| `agent_ingest_v3.sql` | `.cyber/project_memory.db` | 3 |
| `architecture_ledger_v2.sql` | `.cyber/architecture_ledger.db` | 2 |
| `control_v3.sql` | `build/cyberd_control.db` | 3 |
| `fleet_supervisor_v1.sql` | `build/cyberd_fleet.db` | 1 |
| `iso_frontier_skills_v1.sql` | `.cyber/iso_frontier.db` | 1 |
| `trajectory_distill_v1.sql` | NODATA (unspecified) | 1 |
| `uscwm_meta_v1.sql` | `.cyber/uscwm_meta.db` | 1 |
| `verifier_calibration_v1.sql` | NODATA (unspecified) | 1 |

## user_version is per database

`user_version` is a single scalar in each database header. These files target
*different* databases, so there is no one forward-only sequence over all of
them. Applying the whole directory to a single database (an inventory exercise,
not a deployment) produces the trace

    3 2 3 1 1 1 1 1

i.e. it regresses twice: `architecture_ledger_v2` (3->2) and
`fleet_supervisor_v1` (3->1). Do not deploy the directory as a unit; apply each
file to its own target database and check `user_version` per database.

## Consumer schema

The migration tables that shipped binaries use must match the schema those
binaries create at runtime. Three of them did not, so the migrated database
could not serve its own consumers. Each case was decided from the code, and in
every case the **migration** was stale, not the query:

| table | shipped schema (authority) | shipped consumers | old migration shape |
|---|---|---|---|
| `mission_clauses` | `clause_sha256` PK (len 64), `source`, `text`, `status`, `created_ns`, `updated_ns` - `src/storage/wal_engine.cpp` | `src/surfaces/cyber_mcp.cpp` (select + insert/upsert), `src/adapter/project_adapter.cpp`, FKs from `objectives`/`chat_history`/`mutation_receipts` | `clause_id` PK, `parent_id`, `body_json`, `status`, `created_at_ns`, `hmac_sha256_hex` |
| `sabotage_blocks` | `block_id` PK, `hns_id`, `model_id`, `vector_code`, `severity`, `action`, `root_cause`, `target_path`, `merkle_sha256`, `ts_ns`, `evidence`, `evidence_sha256`, `repeat_fp_count`, `detector_defect` - `src/storage/wal_engine.cpp` | `src/control/autonomous_pipeline.cpp` (select + insert), `src/control/self_model.cpp` | `block_id` PK, `task_id`, `detector_id`, `classification`, `evidence`, `remediation_note`, `created_at_ns` |
| `ingest_watermarks` | `(source_kind, source_path, table_name)` PK, `file_inode`, `file_size`, `file_mtime_ns`, `last_rowid`, `last_ts_ms`, `last_ordinal`, `last_byte_off`, `rows_ingested`, `updated_ts_ns` - `src/adapter/agent_db_ingest.cpp`, `src/adapter/agent_history.cpp` | both adapters | `source_db` PK, `db_path`, `last_ts_ns`, `last_cursor_id`, `rows_ingested`, `bytes_compacted`, `updated_at_ns` |

The migration definitions were corrected in place (same file names,
same `user_version`), because this is a table-shape conflict, not a missing
column: an additive `ALTER TABLE` would leave the old PRIMARY KEY and the old
`NOT NULL` columns, so the shipped insert would prepare and then fail at run
time. A rebuild is not expressible idempotently in plain SQL, and every file is
re-applied by the receipt. The runtime databases (`build/cyberd_control.db`,
`.cyber/project_memory.db`) already carry the shipped shape - they are created
by the binaries - so no deployed database holds the superseded shape.

`receipts_v3` and `handoff_checkpoints` have no shipped consumer at all
(`NODATA:no-shipped-consumer`) - the migration is the only definition.

`fleet_supervisor_v1.sql` is the positive control: it is byte-identical (modulo
one comment line) to the schema embedded in `src/control/fleet_supervisor.cpp`,
and every fleet statement prepares.

`scripts/verify/validate_plan30_migrations.sh` still asserts the superseded
control/ingest shapes (`mission_clauses.clause_id`, `sabotage_blocks.task_id`,
`ingest_watermarks.source_db`, and the `sabotage_blocks` empty-evidence CHECK).
It is outside this change's ownership and now needs the same update.

## Receipt

`tests/test_migrations.cpp` proves: manifest/checksum (with a one-byte mutation
control), filename-order inventory, idempotence, consumer prepares, forward-only
refusal (with a raw-SQL fail-open control), and rollback of a migration killed
mid-transaction. It is standalone (SQLite via `cyber/sqlite_dyn.hpp`):

    g++ -std=c++23 -O2 -Iinclude -Itests tests/test_migrations.cpp -ldl \
        -o /tmp/opencode/test_migrations && /tmp/opencode/test_migrations

It exits 0 only when every consumer prepares.
