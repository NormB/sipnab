# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""cargo-deny's license allow list admits no GPL-family license.

sipnab is "MIT OR Apache-2.0", and the owner's dependency rule is no GPL
dependencies. deny.toml's `[licenses] allow` list is what makes cargo-deny
refuse one, in CI's Security audit job. It held "GPL-3.0" and
"GPL-3.0-only" from ac767d49b (2026-04-09), when sipnab itself was
GPL-3.0-only, and kept them after the relicensing to MIT OR Apache-2.0
(24b826d89, 2026-04-14), so a GPL-only crate would have passed the gate.

An expression such as r-efi's "MIT OR Apache-2.0 OR LGPL-2.1-or-later"
still passes without any GPL entry: cargo-deny accepts an OR expression when
one of its terms is allowed. So the list needs no GPL-family identifier at
all, and these tests refuse one anywhere cargo-deny reads an allowance: the
`allow` list and every `[[licenses.exceptions]]` entry.
"""

import pathlib
import re
import tomllib

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]

# GPL, LGPL and AGPL in every SPDX spelling: "GPL-3.0", "GPL-3.0-only",
# "GPL-2.0+", "LGPL-2.1-or-later", "AGPL-3.0", and lower case.
_GPL_FAMILY = re.compile(r"(?:^|[^A-Za-z])(?:A|L)?GPL(?:[^A-Za-z]|$)", re.IGNORECASE)


def gpl_family(identifiers):
    """The identifiers in `identifiers` that name a GPL-family license."""
    return [i for i in identifiers if _GPL_FAMILY.search(i)]


def allowed_licenses(deny_text):
    """Every license identifier `deny_text` allows: the [licenses] allow
    list, then each exception's allow list."""
    licenses = tomllib.loads(deny_text).get("licenses", {})
    allowed = list(licenses.get("allow", []))
    for exception in licenses.get("exceptions", []):
        allowed.extend(exception.get("allow", []))
    return allowed


# ── the repository's deny.toml ──────────────────────────────────────────


def test_the_repository_deny_toml_allows_no_gpl_family_license():
    allowed = allowed_licenses((REPO / "deny.toml").read_text(encoding="utf-8"))
    assert allowed, "deny.toml must have a [licenses] allow list to check"
    found = gpl_family(allowed)
    assert not found, f"deny.toml allows GPL-family licenses {found}; sipnab takes no GPL dependency"


def test_the_repository_deny_toml_still_allows_the_projects_own_licenses():
    allowed = allowed_licenses((REPO / "deny.toml").read_text(encoding="utf-8"))
    for spdx in ("MIT", "Apache-2.0"):
        assert spdx in allowed, f"deny.toml must allow {spdx}, one of sipnab's own licenses"


# ── the rule, driven ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "spdx",
    [
        "GPL-3.0",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "GPL-2.0",
        "GPL-2.0+",
        "GPL-2.0-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0",
        "AGPL-3.0",
        "AGPL-3.0-only",
        "gpl-3.0",
        "GPL",
    ],
)
def test_a_gpl_family_identifier_is_caught(spdx):
    assert gpl_family([spdx]) == [spdx], f"{spdx!r} is GPL-family"


@pytest.mark.parametrize(
    "spdx",
    [
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "Unicode-3.0",
        "Unicode-DFS-2016",
        "Zlib",
        "OpenSSL",
        "CC0-1.0",
        "MPL-2.0",
        "EUPL-1.2",
    ],
)
def test_a_permissive_or_other_identifier_is_not_caught(spdx):
    assert gpl_family([spdx]) == [], f"{spdx!r} is not GPL-family"


def _deny(allow, exceptions=""):
    items = ", ".join(f'"{a}"' for a in allow)
    return f"[licenses]\nallow = [{items}]\nconfidence-threshold = 0.8\n{exceptions}"


def test_gpl_added_back_to_the_allow_list_is_refused():
    found = gpl_family(allowed_licenses(_deny(["MIT", "Apache-2.0", "GPL-3.0-only"])))
    assert found == ["GPL-3.0-only"], f"a re-added GPL entry must be found: {found}"


def test_both_former_entries_are_refused():
    found = gpl_family(allowed_licenses(_deny(["MIT", "GPL-3.0", "GPL-3.0-only", "OpenSSL"])))
    assert found == ["GPL-3.0", "GPL-3.0-only"], f"both former entries: {found}"


def test_a_gpl_exception_for_one_crate_is_refused():
    exception = '\n[[licenses.exceptions]]\ncrate = "some-crate"\nallow = ["LGPL-3.0"]\n'
    found = gpl_family(allowed_licenses(_deny(["MIT"], exception)))
    assert found == ["LGPL-3.0"], f"an exception is an allowance too: {found}"


def test_the_existing_cc0_exception_is_read_and_not_refused():
    exception = '\n[[licenses.exceptions]]\ncrate = "tiny-keccak"\nallow = ["CC0-1.0"]\n'
    allowed = allowed_licenses(_deny(["MIT"], exception))
    assert allowed == ["MIT", "CC0-1.0"], f"exceptions are read: {allowed}"
    assert gpl_family(allowed) == [], "CC0-1.0 is not GPL-family"


def test_a_deny_toml_without_a_licenses_table_allows_nothing():
    assert allowed_licenses("[advisories]\nyanked = \"deny\"\n") == [], "no [licenses], no allowances"


def test_an_empty_allow_list_allows_nothing():
    assert allowed_licenses(_deny([])) == [], "an empty list"


def test_a_name_that_only_contains_the_letters_is_not_caught():
    # Identifiers are delimited; "GPL" inside a longer word is not one.
    assert gpl_family(["NGPLX-1.0", "XGPL"]) == [], "only a delimited GPL, LGPL or AGPL counts"
