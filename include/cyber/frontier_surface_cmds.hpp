#pragma once

#include <string>

namespace cyber::cli {

/* Plan 32-39 modular CLI surface dispatcher:
 *   cyber bridge     status|calibrate|verify|infer|elicit [--model <id>] [--kind procrustes|ridge|gw-ot] [--anchors <path>] [--db <path>] [--json]
 *   cyber bridge     judge [--db <path>] [--panel <receipt.json>]
 *                    [--producer-plane <p>] [--judge-plane <p>]
 *                    [--gallery-max-ticks N] [--gallery-tick-ms N] [--decode-ms X] [--json]
 *   cyber workflow   run [--id W-01..W-11|all] [--db <path>] [--json]
 *   cyber loop       status [--db <path>] [--json]
 *   cyber loop       dag status|verify|append [--db <path>]
 *                    [--mode talker|reasoner] [--phase <p>]
 *                    [--kind root|turn|hypothesis|fork|merge|abort]
 *                    [--parents <sha[,sha]>] [--provenance operator|system|tool|untrusted_external|memory]
 *                    [--content <text>|--payload <json>] [--reason <text>]
 *                    [--hypothesis-id <id>] [--receipt-sha <hex>]
 *                    [--producer-plane <p>] [--judge-plane <p>] [--verdict VERIFIED|CERTIFIED]
 *                    [--json]
 *   cyber energy     verify [--db <path>] [--json]
 *   cyber repair     run [--db <path>] [--json]
 *   cyber forage     run [--budget N] [--db <path>] [--json]
 *   cyber belief     status|verify [--db <path>] [--subject <id>] [--json]
 *   cyber sheaf      gate [--repo <path>] [--db <path>] [--json]
 *   cyber governor   replay|gate [--db <path>] [--json]
 *   cyber mathlab    run --algo DM-VNE|CTQW|SB|LORENTZ|LOGSIG|BBP|EDFL|FWHT|OMD|NBTS [--db <path>] [--json]
 *   cyber mathlab    retire-list [--db <path>] [--json]
 *   cyber route      explain|select [--config <toml>] [--task <cls>] [--privacy-strict]
 *                    [--hour 0-23] [--prompt-tokens N|--core-tokens N] [--output-tokens N] [--hops N]
 *                    [--sheaf-h1 N] [--confidential] [--provider <name>] [--endpoint <url>]
 *                    [--zdr-cloud] [--cloud-provider <name>] [--weights-gb X]
 *                    [--kv-bytes-per-token N] [--small-model <id>] [--large-model <id>]
 *                    [--db <path>] [--json]
 *   cyber provider   fingerprint|conformance [--json]
 *   cyber validate   prereg|run|canary|replicate [--db <path>] [--json]
 *   cyber experiment validate|archive|evaluate [--db <path>] [--receipt <path>]
 *                    [--matched-control <id>] [--hypothesis-id <id>] [--knob <name>]
 *                    [--family <name>] [--trials N] [--min-trials N] [--min-lift-pp X]
 *                    [--kill-line-pp X] [--e-threshold X] [--max-truncated N] [--json]
 *   cyber geometry   summary|subspace|bivector|holonomy|cone|dof
 *                    [--in <matrix-file>] [--op <matrix-file>] [--rows N] [--cols N]
 *                    [--k K] [--split N] [--seed S] [--open] [--out <path>] [--json]
 *                    (k=12 is a mathematical forensic lens, not physical spacetime)
 *
 * Sets *handled = true and returns exit code when argv[1] matches one of the
 * above verbs; sets *handled = false and returns 0 otherwise.
 */
int cmd_frontier_surface(int argc, char** argv, bool* handled);

/* Reads real homeostasis_ticks from a frontier.db WAL and prints summary.
 * Returns true if the DB opened and contained valid readable data; false
 * otherwise (still prints an honest NODATA message). */
bool print_governor_wal_summary(const std::string& db_path, bool json);

} // namespace cyber::cli
