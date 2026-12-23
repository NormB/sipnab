# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""scripts/publish-schemas.py writes each schema sipnab owns where its `$id`
says the site serves it, and nothing else."""

import json
import pathlib

from conftest import load

ps = load("publish-schemas")

REPO = pathlib.Path(__file__).resolve().parents[2]


def schema(tmp, name, schema_id):
    p = tmp / name
    p.write_text(json.dumps({"$id": schema_id, "type": "object"}), encoding="utf-8")
    return p


def test_success_each_owned_schema_lands_at_its_id(tmp_path):
    src, static = tmp_path / "schemas", tmp_path / "static"
    src.mkdir()
    a = schema(src, "a.schema.json", "https://sipnab.com/schemas/a.schema.json")
    schema(src, "vcon.schema.json", "https://ietf.org/vcon/schemas/unsigned-vcon.json")
    assert ps.main([str(src), str(static)]) == 0
    published = sorted(p.relative_to(static).as_posix() for p in static.rglob("*") if p.is_file())
    assert published == ["schemas/a.schema.json"], published
    assert (static / "schemas/a.schema.json").read_bytes() == a.read_bytes(), "the copy is the file byte for byte"


def test_success_every_owned_schema_of_the_repository_is_published(tmp_path):
    found = ps.targets(REPO / "tests" / "schemas")
    owned = sorted(
        p.name
        for p in (REPO / "tests" / "schemas").glob("*.schema.json")
        if json.loads(p.read_text(encoding="utf-8")).get("$id", "").startswith("https://sipnab.com/")
    )
    assert sorted(p.name for p, _ in found) == owned, found
    assert all(rel == f"schemas/{p.name}" for p, rel in found), f"an $id does not name its own file: {found}"


def test_failure_an_id_that_climbs_out_of_the_site_is_refused(tmp_path, capsys):
    src = tmp_path / "schemas"
    src.mkdir()
    schema(src, "a.schema.json", "https://sipnab.com/../etc/a.json")
    assert ps.main([str(src), str(tmp_path / "static")]) == 1
    assert "is not a file path" in capsys.readouterr().err
    assert not (tmp_path / "static").exists(), "nothing was written"


def test_failure_no_owned_schema_is_an_error(tmp_path, capsys):
    src = tmp_path / "schemas"
    src.mkdir()
    schema(src, "vcon.schema.json", "https://ietf.org/vcon/schemas/unsigned-vcon.json")
    assert ps.main([str(src), str(tmp_path / "static")]) == 1
    assert "no schema" in capsys.readouterr().err
