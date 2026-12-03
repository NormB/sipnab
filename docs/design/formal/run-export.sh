#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Regenerate tests/fixtures/formal/sip_dialog_traces.txt.gz: TLC enumerates
# every complete behavior at each of the four bounds, and export_traces.py
# writes their union. TLC's output goes to $TLA_TOOLS/meta and is removed.
#
# usage: TLA_TOOLS=<dir> run-export.sh [fixture path]
set -eu
: "${TLA_TOOLS:?set TLA_TOOLS to the directory holding jre/ and tla2tools.jar}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
fixture=${1:-$root/tests/fixtures/formal/sip_dialog_traces.txt.gz}
logs=
trap 'rm -f $logs' EXIT
mkdir -p "$TLA_TOOLS/meta"
for bound in Retx Loss ReInvite Rogue; do
    log="$TLA_TOOLS/meta/export-$bound.log"
    logs="$logs $log"
    TLA_MODULE=SipDialogTraces.tla sh "$here/run-tlc.sh" "Traces$bound.cfg" > "$log" 2>&1 || true
done
mkdir -p "$(dirname "$fixture")"
# shellcheck disable=SC2086
python3 -I "$here/export_traces.py" "$fixture" $logs
