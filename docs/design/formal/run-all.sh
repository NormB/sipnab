#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Check SipDialogObserver at each of its bounds, one TLC run each.
# Exit status 0 only when every run ends "No error has been found".
#
# usage: TLA_TOOLS=<dir> run-all.sh [seconds per run [config.cfg...]]
# With no configurations named, runs every SipDialog*.cfg but the exports.
set -u
here=$(cd "$(dirname "$0")" && pwd)
per=${1:-180}
[ $# -gt 0 ] && shift
if [ $# -eq 0 ]; then
    set -- SipDialogObserver.cfg SipDialogLoss.cfg SipDialogReInvite.cfg SipDialogRogue.cfg
fi
status=0
for cfg in "$@"; do
    echo "== $cfg"
    out=$(timeout "$per" sh "$here/run-tlc.sh" "$cfg" 2>&1)
    echo "$out" | grep -E "violated|^Error|states generated|depth of the complete|Finished in|No error has been found"
    echo "$out" | grep "^Progress" | tail -1
    echo "$out" | grep -q "No error has been found" || status=1
done
exit $status
