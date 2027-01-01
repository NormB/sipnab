# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""packaging/homebrew/test-real-sums.sh reads the newest release that has its
macOS archive: the macOS files follow the Linux files of a release."""

import os
import pathlib
import subprocess

CHECKER = pathlib.Path(__file__).resolve().parents[2] / "packaging/homebrew/test-real-sums.sh"

GH = """#!/bin/sh
case "$1" in
  api) cat "$RELEASES/tags" ;;
  release) while [ "$1" != --dir ]; do case "$1" in v*) tag="$1" ;; esac; shift; done
           cp "$RELEASES/$tag" "$2/SHA256SUMS.txt" ;;
esac
"""


def manifest(version, macos=True):
    names = [f"sipnab-{version}-{t}.tar.gz" for t in (
        "aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl", "x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl")]
    names += [f"sipnab_{version}_{a}.deb" for a in ("amd64", "arm64", "amd64-noaudio", "arm64-noaudio")]
    names += [f"sipnab-{version}-1.{a}.rpm" for a in ("x86_64", "aarch64", "x86_64-noaudio", "aarch64-noaudio")]
    names += [f"sipnab-{version}.cdx.json"] + [f"sipnab-{version}-aarch64-apple-darwin.tar.gz"] * macos
    return "".join(f"{n + 1:064x}  {name}\n" for n, name in enumerate(names))


def check(tmp_path, releases):
    (tmp_path / "gh").write_text(GH)
    (tmp_path / "gh").chmod(0o755)
    (tmp_path / "tags").write_text("".join(f"{tag}\n" for tag in releases))
    for tag, text in releases.items():
        (tmp_path / tag).write_text(text)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "RELEASES": str(tmp_path), "GH_REPO": "o/r"}
    done = subprocess.run(["bash", str(CHECKER)], env=env, capture_output=True, text=True, check=False)
    return done.returncode, done.stdout + done.stderr


def test_the_newest_release_is_checked_when_it_has_its_macos_archive(tmp_path):
    code, said = check(tmp_path, {"v9.9.9": manifest("9.9.9"), "v9.9.8": manifest("9.9.8")})
    assert code == 0, said
    assert "real release manifest: o/r v9.9.9" in said


def test_a_release_that_waits_for_its_macos_files_leaves_the_one_before(tmp_path):
    code, said = check(tmp_path, {"v9.9.9": manifest("9.9.9", macos=False), "v9.9.8": manifest("9.9.8")})
    assert code == 0, said
    assert "real release manifest: o/r v9.9.8" in said and "no macOS archive in v9.9.9" in said


def test_no_release_with_a_macos_archive_fails(tmp_path):
    code, said = check(tmp_path, {"v9.9.9": manifest("9.9.9", macos=False), "v9.9.8": manifest("9.9.8", macos=False)})
    assert code == 1 and "none of these releases" in said


def test_a_list_that_is_no_whole_release_still_fails(tmp_path):
    cut = "".join(manifest("9.9.9").splitlines(keepends=True)[-3:])
    code, said = check(tmp_path, {"v9.9.9": cut})
    assert code == 1 and "not a whole release" in said


def test_no_release_and_an_empty_list_fail(tmp_path):
    assert check(tmp_path, {})[0] == 1
    assert check(tmp_path, {"v9.9.9": ""})[0] == 1
