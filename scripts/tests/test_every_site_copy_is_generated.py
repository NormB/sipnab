# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""Every docs page that has a site copy gets that copy from a generator.

`DOCS_TO_SITE` (scripts/build-site-internals.py) maps a docs page to its site
page. Until 2026-12-11 one entry, `benchmarks.md`, named a site page that no
generator wrote: both copies were edited by hand. On main 5f17bbc1f a measured
paragraph reached docs/benchmarks.md and not the site copy, and no gate
compared the two copies' prose (SITE-MIRROR-SYNC-NOT-GATED). The site copy
also carried figures the docs copy did not, and the other way round.

The rule now lives in one place, `copies_no_generator_writes` in
scripts/build-site-pages.py. The generator refuses to run while any entry
breaks it, and tests/dev_docs_drift_test.rs `site_pages_mirror_is_current`
runs the generator, so the generator that writes the copies (the fixer) and the
gate that checks them apply the same rule.
"""

import pytest
from conftest import load

PAGES = load("build-site-pages")


def pairs(*items):
    """A `written` set from (source, site) tuples."""
    return set(items)


# ── Success: every mapped page has a writer ─────────────────────────────────


def test_an_empty_map_has_no_hand_kept_copy():
    assert PAGES.copies_no_generator_writes({}, pairs()) == [], (
        "no map entry means nothing can be hand-kept"
    )


def test_a_page_the_site_generator_writes_passes():
    written = pairs(("docs/library.md", "library.md"))
    assert PAGES.copies_no_generator_writes({"library.md": "library.md"}, written) == [], (
        "docs/library.md -> library.md is written by build-site-pages.py"
    )


def test_a_page_written_under_another_site_name_passes():
    written = pairs(("docs/client-examples.md", "examples.md"))
    got = PAGES.copies_no_generator_writes({"client-examples.md": "examples.md"}, written)
    assert got == [], "the site name may differ from the docs name"


def test_an_internals_page_passes():
    written = pairs(("docs/internals/profiling.md", "internals/profiling.md"))
    got = PAGES.copies_no_generator_writes(
        {"internals/profiling.md": "internals/profiling.md"}, written
    )
    assert got == [], "build-site-internals.py writes docs/internals pages"


def test_a_source_outside_docs_passes():
    written = pairs(("CONTRIBUTING.md", "contributing.md"))
    got = PAGES.copies_no_generator_writes({"../CONTRIBUTING.md": "contributing.md"}, written)
    assert got == [], "a docs-relative key with ../ names a repository-root source"


# ── Failure: a mapped site page no generator writes ─────────────────────────


def test_a_page_no_generator_writes_is_reported():
    got = PAGES.copies_no_generator_writes(
        {"benchmarks.md": "benchmarks.md"}, pairs(("docs/library.md", "library.md"))
    )
    assert got == ["docs/benchmarks.md -> website/content/docs/benchmarks.md"], (
        f"a hand-kept copy must be named, got {got!r}"
    )


def test_a_source_written_to_a_different_site_page_is_reported():
    written = pairs(("docs/benchmarks.md", "bench.md"))
    got = PAGES.copies_no_generator_writes({"benchmarks.md": "benchmarks.md"}, written)
    assert got == ["docs/benchmarks.md -> website/content/docs/benchmarks.md"], (
        "the generator writing the source to ANOTHER page leaves the mapped page hand-kept"
    )


def test_a_site_page_written_from_a_different_source_is_reported():
    written = pairs(("docs/other.md", "benchmarks.md"))
    got = PAGES.copies_no_generator_writes({"benchmarks.md": "benchmarks.md"}, written)
    assert got == ["docs/benchmarks.md -> website/content/docs/benchmarks.md"], (
        "a site page generated from another source is not a copy of this docs page"
    )


# ── Edge ────────────────────────────────────────────────────────────────────


def test_every_hand_kept_copy_is_reported_in_order():
    got = PAGES.copies_no_generator_writes(
        {"z.md": "z.md", "a.md": "a.md", "m.md": "m.md"},
        pairs(("docs/m.md", "m.md")),
    )
    assert got == [
        "docs/a.md -> website/content/docs/a.md",
        "docs/z.md -> website/content/docs/z.md",
    ], f"each offender once, sorted, got {got!r}"


def test_written_pairs_covers_both_generators():
    written = PAGES.written_pairs()
    assert ("docs/library.md", "library.md") in written, "build-site-pages.py PAGES"
    assert ("docs/internals/profiling.md", "internals/profiling.md") in written, (
        "build-site-internals.py PAGES, under internals/"
    )
    assert len(written) > 50, f"only {len(written)} written pages: the registries were not read"


def test_the_repository_has_no_hand_kept_copy():
    got = PAGES.copies_no_generator_writes(PAGES.DOCS_TO_SITE, PAGES.written_pairs())
    assert got == [], (
        "these site pages have a docs source but no generator writes them, so the two "
        f"copies can drift with no gate seeing it: {got!r}. Register each in "
        "build-site-pages.py PAGES and run the generator."
    )


def test_the_generator_refuses_while_a_copy_is_hand_kept(monkeypatch, tmp_path):
    extra = dict(PAGES.DOCS_TO_SITE)
    extra["hand-kept-example.md"] = "hand-kept-example.md"
    monkeypatch.setattr(PAGES, "DOCS_TO_SITE", extra)
    with pytest.raises(SystemExit) as refused:
        PAGES.main([str(tmp_path / "pages"), str(tmp_path / "static")])
    message = str(refused.value)
    assert "docs/hand-kept-example.md -> website/content/docs/hand-kept-example.md" in message, (
        f"the refusal must name the hand-kept copy, got {message!r}"
    )
    assert not (tmp_path / "pages").exists(), "a refused run must write no page"
