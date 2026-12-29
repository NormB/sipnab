# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""The site folds a long option row, and loses none of its text."""

import importlib.util
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]


def pages():
    spec = importlib.util.spec_from_file_location("build_site_pages", ROOT / "scripts/build-site-pages.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def row(about):
    return f"| `-x`, `--example` | `<A\\|B>` | -- | 0.1.0 | {about} |"


LONG = "More " + "word " * 60 + "end"


def test_folding_keeps_every_word_of_the_reference():
    source = (ROOT / "docs/cli-reference.md").read_text(encoding="utf-8")
    folded = pages().fold_option_rows(source)
    assert folded.count("<details>") > 150, "the rows are read wrongly"
    unfolded = re.sub(r"<details><summary>.*?</summary>(.*?)</details>", r"\1", folded)
    assert unfolded == source


def test_the_first_sentence_stays_in_sight():
    folded = pages().fold_option_rows(row(f"Reads one file and prints what it holds. {LONG}"))
    assert folded == (
        "| `-x`, `--example` | `<A\\|B>` | -- | 0.1.0 | Reads one file and prints what it holds. "
        f"<details><summary>More about `--example`</summary>{LONG}</details> |"
    )


def test_a_short_row_stays_whole():
    short = row("Reads one file and prints what it holds. Needs `-N`.")
    assert pages().fold_option_rows(short) == short


def test_no_cut_inside_code_or_brackets():
    text = f"Takes a list of names (one for each file. Two are possible) or `a. B` in one line. {LONG}"
    folded = pages().fold_option_rows(row(text))
    assert "`a. B` in one line. <details>" in folded


def test_only_option_tables_change():
    other = f"| `1` | Runtime failure of the kind that this table lists. {LONG} |"
    assert pages().fold_option_rows(other) == other
