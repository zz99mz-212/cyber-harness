#pragma once

namespace cyber::cli {

/* Plan 31 L15.5 CLI surface verbs:
 *   cyber iso      [profile|benchmark] [--json]
 *   cyber uscwm    [stats|query|blast|clones|coupling|drift] [--repo <dir>] [--json]
 *   cyber frontier [status|run] [--json]
 *   cyber fleet    [list|status] [--json]
 *   cyber attest   [mint|verify] [--bundle <path>] [--json]
 *   cyber pack     [list|verify|attach] [--catalog <path>] [--pack <id>] [--repo <dir>] [--json]
 */
int cmd_iso(int argc, char** argv);
int cmd_uscwm(int argc, char** argv);
int cmd_frontier(int argc, char** argv);
int cmd_fleet(int argc, char** argv);
int cmd_attest(int argc, char** argv);
int cmd_pack(int argc, char** argv);

} // namespace cyber::cli
