#!/bin/sh
# A real minimal crashing candidate: it starts, identifies itself, and exits
# non-zero. It is deliberately not a hang, so a bounded canary observes a crash
# (exit) rather than a timeout. Used by test_self_upgrade's CW_30_25 case.
echo "crashing-candidate: deliberate failure" >&2
exit 7
