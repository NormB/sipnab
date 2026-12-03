#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Run TLC on one module of this directory with one configuration.
#
# usage: run-tlc.sh <config.cfg> [extra TLC arguments...]
#
# The module is SipDialogObserver.tla unless TLA_MODULE names another.
# TLA_TOOLS names a directory holding jre/ (a Java 21 runtime) and
# tla2tools.jar (TLA+ v1.7.4); docs/design/formal-sip-dialog.md gives their
# digests. TLC's working files go to $TLA_TOOLS/meta, never into the tree.
set -eu
: "${TLA_TOOLS:?set TLA_TOOLS to the directory holding jre/ and tla2tools.jar}"
module=${TLA_MODULE:-SipDialogObserver.tla}
here=$(cd "$(dirname "$0")" && pwd)
cfg=$1
shift
cd "$here"
exec "$TLA_TOOLS/jre/bin/java" -Xmx4g -XX:+UseParallelGC \
    -cp "$TLA_TOOLS/tla2tools.jar" tlc2.TLC \
    -workers 2 -deadlock -cleanup -metadir "$TLA_TOOLS/meta" \
    -config "$cfg" "$@" "$module"
