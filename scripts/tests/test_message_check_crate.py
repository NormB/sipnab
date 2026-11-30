# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""crates/sipnab-message-check is a development tool and never ships.

COMMIT-MSG-HOOK-BUILDS-CARGO moved the message check out of an `#[ignore]`d
test of tests/private_identity_test.rs into this workspace member, so a commit
message check no longer builds sipnab. The member must stay out of every
release artifact: crates.io (publish = false, and scripts/publish-crates.py
leaves it out), the sipnab crate's own file list, the .deb, .rpm and Homebrew
packaging, the binaries the release workflow builds, and the SBOMs it uploads.
These tests read the real files.
"""

import pathlib
import re
import tomllib

from conftest import load

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
NAME = "sipnab-message-check"
CRATE = REPO / "crates" / NAME
RELEASE = REPO / ".github/workflows/release.yml"

publish_crates = load("publish-crates")


def manifest(path):
    return tomllib.loads(path.read_text(encoding="utf-8"))


def test_success_the_crate_is_a_workspace_member():
    assert f"crates/{NAME}" in manifest(REPO / "Cargo.toml")["workspace"]["members"], \
        "the hook and CI build it with -p, so it is a member"


def test_success_the_crate_is_never_published():
    assert manifest(CRATE / "Cargo.toml")["package"].get("publish") is False, "publish = false"


def test_success_publish_crates_leaves_it_out():
    names = [c.name for c in publish_crates.publishable(REPO)]
    assert "sipnab" in names, names
    assert NAME not in names, names


def test_failure_the_sipnab_crate_ships_no_file_of_it():
    # The sipnab crate ships a few test support files of its own; never the
    # message check's crate or the rules file it compiles.
    include = manifest(REPO / "Cargo.toml")["package"]["include"]
    shipped = [p for p in include if p.lstrip("!/").startswith("crates/") or "message_identity" in p]
    assert shipped == [], shipped


def test_failure_no_packaging_file_names_it():
    named = [p.relative_to(REPO).as_posix() for p in (REPO / "packaging").rglob("*")
             if p.is_file() and NAME in p.read_text(encoding="utf-8", errors="replace")]
    assert named == [], named


def test_failure_the_release_workflow_never_names_it():
    assert NAME not in RELEASE.read_text(encoding="utf-8"), "release.yml builds, packs and uploads nothing of it"


def test_edge_the_release_uploads_only_the_two_named_sboms():
    # cargo-cyclonedx writes one SBOM per workspace member; release.yml moves
    # only sipnab's and sipnab-audio's into artifacts/.
    moved = re.findall(r"mv (\S*)sbom\.json \"artifacts/", RELEASE.read_text(encoding="utf-8"))
    assert sorted(moved) == ["", "crates/sipnab-audio/"], moved


def test_edge_the_release_builds_no_whole_workspace():
    builds = [line.strip() for line in RELEASE.read_text(encoding="utf-8").splitlines()
              if re.search(r"\b(cargo|cross) build\b", line)]
    assert builds, "the release builds something"
    assert not [b for b in builds if "--workspace" in b or "--all" in b.split()], builds
