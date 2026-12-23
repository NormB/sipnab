#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Copy each report schema sipnab owns to the place its `$id` names.

    publish-schemas.py SCHEMAS_DIR STATIC_DIR

A schema in SCHEMAS_DIR (tests/schemas/) whose `$id` starts with
https://sipnab.com/ is written to STATIC_DIR (website/static/) under the
rest of that URL, so the site serves it at its `$id`:
https://sipnab.com/schemas/call_report.schema.json is
website/static/schemas/call_report.schema.json. A schema with any other
`$id` (the IETF vCon schemas) is not sipnab's to publish and is left out.

pages.yml runs it before `zola build`, which copies static/ as it is; the
copies are never committed, so tests/schemas/ stays the one copy.

Prints one line per file written. Exit 0: every owned schema written. 1: a
schema that is not JSON, an `$id` that is not a plain path under the site,
or no owned schema at all (a moved directory would otherwise publish
nothing and pass).
"""

from __future__ import annotations

import json
import pathlib
import sys

SITE = "https://sipnab.com/"


def targets(schemas_dir: pathlib.Path) -> list[tuple[pathlib.Path, str]]:
    """(schema file, its path under the site) for each schema sipnab owns,
    sorted by file name."""
    out = []
    for path in sorted(schemas_dir.glob("*.schema.json")):
        schema_id = json.loads(path.read_text(encoding="utf-8")).get("$id", "")
        if not isinstance(schema_id, str) or not schema_id.startswith(SITE):
            continue
        rel = schema_id[len(SITE) :]
        parts = rel.split("/")
        if not rel or any(p in ("", ".", "..") for p in parts) or not rel.endswith(".json"):
            raise ValueError(f"{path.name}: $id {schema_id!r} is not a file path under {SITE}")
        out.append((path, rel))
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: publish-schemas.py SCHEMAS_DIR STATIC_DIR", file=sys.stderr)
        return 1
    schemas_dir, static_dir = (pathlib.Path(a) for a in argv)
    try:
        found = targets(schemas_dir)
    except (OSError, ValueError) as e:
        print(f"publish-schemas: {e}", file=sys.stderr)
        return 1
    if not found:
        print(f"publish-schemas: no schema in {schemas_dir} has an $id under {SITE}", file=sys.stderr)
        return 1
    for path, rel in found:
        dest = static_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(path.read_bytes())
        print(f"{path} -> {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
