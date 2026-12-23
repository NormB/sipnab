#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Classify the changes between two versions of a sipnab output contract.

docs/stability.md states what sipnab promises about its machine-readable
surfaces. This script compares an OLD and a NEW snapshot of one surface and
says which changes break a program written against OLD:

    contract-diff.py --kind schema  OLD.json NEW.json   # a JSON Schema
    contract-diff.py --kind openapi OLD.json NEW.json   # an OpenAPI document
    contract-diff.py --kind cli     OLD.json NEW.json   # tests/contract/cli.json
    contract-diff.py --kind config  OLD.json NEW.json   # tests/contract/config.json
    contract-diff.py --kind mcp     OLD.json NEW.json   # tests/contract/mcp.json
    contract-diff.py --kind metrics OLD.json NEW.json   # tests/contract/metrics.json

`schema` is for the report schemas in tests/schemas/; `openapi` is for
website/static/openapi.json, the REST API under /v1; `cli`, `config`, `mcp`
and `metrics` are for the command line, configuration, MCP tool and
Prometheus metric snapshots
tests/contract_snapshot_test.rs writes.

A schema is read from the side of the program that handles the value:

- the reader rule, for what sipnab sends (a report, a response body):
  breaking when a property disappears or stops being required; when a value
  can take a type the old schema did not allow (`null` included; no `type`
  allows every type); when a closed enum gains a value or loses its list;
  when a `const` changes; when a bound loosens or a pattern or format changes
  or goes; when items stop being unique; when an alternative (`oneOf`,
  `anyOf`) appears or an `allOf` member goes.
- the writer rule, for what a client sends (a request body, a parameter):
  breaking when sipnab stops accepting a value it accepted: a type dropped,
  an enum value removed, an enum or a `const` where there was none, a bound
  tightened, a pattern or format set or changed, unknown members newly
  refused, a property removed or newly required, a default changed or
  removed, an alternative removed or an `allOf` member added.
- both: a `not` that changes is breaking, because it is not compared.

The document: breaking when an operation, a response status, a parameter, a
request body or a request media type disappears; when a parameter or a
request body becomes required.

The command line, read as a script that runs sipnab: breaking when a flag,
a name of one, a short name, an argument, a listed value or an environment
variable disappears; when a flag starts or stops taking a value, its value
may no longer be left out, it may no longer be repeated, or it becomes
required; when a default changes or goes; when a list of values is set;
when an exit code appears, disappears or changes the lead of its meaning.

The configuration file, read as a file written for the older release:
breaking when a key disappears (sipnab loads the file and ignores the key),
its type changes, a default written as one value changes, or an old name of
a renamed key is no longer read. A new key and a key renamed with its old
name kept are additive.

The MCP tools, read as a client that calls them: breaking when a tool
disappears, when a hint becomes less safe (no longer read-only, now
destructive, no longer idempotent, now reaching outside sipnab), and by the
writer rule on its argument schema.

The Prometheus metrics, read as a dashboard or a rule that queries them:
breaking when a family disappears, its type changes, or a label disappears
or appears. A new family is additive.

An enum that may grow without notice says so with `"x-sipnab-open-enum":
true` in both versions. Only local references (`#/...`) are followed; any
other reference is an error, because a part of the contract this script cannot
read is a part it cannot vouch for.

    contract-diff.py --against REF   # every surface of the work tree against REF

`--against` reads each surface file at REF with git and in the work tree
(the current directory, the top of a clone): website/static/openapi.json,
each tests/schemas/ schema sipnab owns and each tests/contract/ snapshot. A
file REF does not hold is reported as "no baseline" and passes; one the work
tree no longer holds is a breaking change.

Prints one line per change, `breaking <path>: <what>` or `additive <path>:
<what>`, then a count. Exit 0: no breaking change. 1: at least one. 2: usage,
read or reference error; nothing was decided.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
from dataclasses import dataclass

METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
ALL_TYPES = frozenset({"string", "number", "integer", "boolean", "object", "array", "null"})
OPEN_ENUM = "x-sipnab-open-enum"
# A value matches one of these alternatives; and every member of `allOf`.
ALTERNATIVES = ("oneOf", "anyOf")
# A larger lower bound or a smaller upper bound refuses a value the old
# schema allowed.
LOWER = ("minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties")
UPPER = ("maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties")
UNSET = object()


class ContractError(Exception):
    """A snapshot this script cannot read as a contract."""


@dataclass(frozen=True)
class Change:
    kind: str  # "breaking" or "additive"
    path: str
    message: str


def _resolve(node, root, seen=()):
    """`node` with every top-level local `$ref` followed, and the refs followed."""
    refs = list(seen)
    while isinstance(node, dict) and "$ref" in node:
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#"):
            raise ContractError(f"reference {ref!r} is not local to the document")
        if ref in refs:
            return node, tuple(refs)
        refs.append(ref)
        target = root
        for part in ref[1:].split("/")[1:]:
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                raise ContractError(f"reference {ref!r} does not resolve")
            target = target[part]
        node = target
    return node, tuple(refs)


def _value_type(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "number"
    if isinstance(v, str):
        return "string"
    return "array" if isinstance(v, list) else "object"


def _types(s, root=None, _depth=0) -> frozenset:
    """The JSON types a value of schema `s` can have. Without `type`, a value
    list limits the types to its values', alternatives to the union of
    theirs, and `allOf` to the intersection of its members'."""
    if root is not None:
        s = _resolve(s, root)[0]
    if s is False:
        return frozenset()
    if not isinstance(s, dict):
        return ALL_TYPES
    t = s.get("type")
    if t is not None:
        ts = frozenset([t] if isinstance(t, str) else t)
        # Every integer is a number.
        return ts | ({"integer"} if "number" in ts else set())
    if "const" in s:
        return frozenset({_value_type(s["const"])})
    if "enum" in s:
        return frozenset(_value_type(v) for v in s["enum"])
    if _depth > 32 or root is None:
        return ALL_TYPES
    out = ALL_TYPES
    for kw in ALTERNATIVES:
        if isinstance(s.get(kw), list):
            out = out & frozenset().union(*(_types(a, root, _depth + 1) for a in s[kw]))
    if isinstance(s.get("allOf"), list):
        for m in s["allOf"]:
            out = out & _types(m, root, _depth + 1)
    return out


def _canon(v) -> str:
    return json.dumps(v, sort_keys=True)


def _bounds(o: dict, n: dict, path: str, side: str, out: list) -> None:
    """Each bound that changed: one that refuses a value it allowed is
    breaking for a writer; one that allows a value it refused is breaking
    for a reader."""
    for kws, tighter in ((LOWER, lambda was, now: now > was), (UPPER, lambda was, now: now < was)):
        for kw in kws:
            was, now = o.get(kw, UNSET), n.get(kw, UNSET)
            if was == now:
                continue
            if now is UNSET:
                tightened, what = False, f"{kw} {was!r} removed"
            elif was is UNSET:
                tightened, what = True, f"{kw} {now!r} set"
            else:
                tightened, what = tighter(was, now), f"{kw} changed from {was!r} to {now!r}"
            out.append(Change("breaking" if tightened == (side == "writer") else "additive", path, what))
    for kw in ("pattern", "format"):
        was, now = o.get(kw, UNSET), n.get(kw, UNSET)
        if was == now:
            continue
        if now is UNSET:
            out.append(Change("breaking" if side == "reader" else "additive", path, f"{kw} removed"))
        elif was is UNSET:
            out.append(Change("breaking" if side == "writer" else "additive", path, f"{kw} {now!r} set"))
        else:
            out.append(Change("breaking", path, f"{kw} changed from {was!r} to {now!r}"))
    was, now = o.get("uniqueItems") is True, n.get("uniqueItems") is True
    if was != now:
        kind = "breaking" if now == (side == "writer") else "additive"
        out.append(Change(kind, path, "items must now be unique" if now else "items need no longer be unique"))


def _reader(o: dict, n: dict, path: str, out: list, o_root, n_root) -> None:
    """The checks of the reader rule on one node (not its children)."""
    added = sorted(_types(n, n_root) - _types(o, o_root))
    if added:
        out.append(Change("breaking", path, f"may now be of type {', '.join(added)}"))
    if "const" in o and n.get("const", UNSET) != o["const"]:
        out.append(Change("breaking", path, f"const {o['const']!r} changed"))
    if "enum" in o:
        if "enum" not in n:
            out.append(Change("breaking", path, "enum list removed"))
        else:
            grown = [v for v in n["enum"] if v not in o["enum"]]
            if grown and not (o.get(OPEN_ENUM) is True and n.get(OPEN_ENUM) is True):
                out.append(Change("breaking", path, f"closed enum gained {grown!r}"))


def _writer(o: dict, n: dict, path: str, out: list, o_root, n_root) -> None:
    """The checks of the writer rule on one node (not its children)."""
    o_types, n_types = _types(o, o_root), _types(n, n_root)
    dropped, grown = sorted(o_types - n_types), sorted(n_types - o_types)
    if dropped:
        out.append(Change("breaking", path, f"no longer accepts type {', '.join(dropped)}"))
    if grown:
        out.append(Change("additive", path, f"now accepts type {', '.join(grown)}"))
    if "const" in n and o.get("const", UNSET) != n["const"]:
        out.append(Change("breaking", path, f"now accepts only {n['const']!r}"))
    elif "const" in o and "const" not in n:
        out.append(Change("additive", path, f"accepts more than {o['const']!r}"))
    if "enum" in n:
        if "enum" not in o:
            out.append(Change("breaking", path, f"now accepts only {n['enum']!r}"))
        else:
            lost = [v for v in o["enum"] if v not in n["enum"]]
            more = [v for v in n["enum"] if v not in o["enum"]]
            if lost:
                out.append(Change("breaking", path, f"no longer accepts {lost!r}"))
            if more:
                out.append(Change("additive", path, f"accepts more values: {more!r}"))
    elif "enum" in o:
        out.append(Change("additive", path, "enum list removed: accepts any value"))
    if "default" in o:
        if "default" not in n:
            out.append(Change("breaking", path, f"default {o['default']!r} removed"))
        elif n["default"] != o["default"]:
            out.append(Change("breaking", path, f"default changed from {o['default']!r} to {n['default']!r}"))
    elif "default" in n:
        out.append(Change("additive", path, f"default stated: {n['default']!r}"))


def _members(o_list, n_list, o_root, n_root, path, kw, side, seen, out) -> None:
    """The members of one `oneOf`, `anyOf` or `allOf`, old against new. A
    member written the same in both is paired with its twin; the rest are
    paired by place, and what is left over was added or removed."""
    o_left = list(range(len(o_list)))
    pairs = []
    n_left = []
    for j, m in enumerate(n_list):
        twin = next((i for i in o_left if _canon(o_list[i]) == _canon(m)), None)
        if twin is None:
            n_left.append(j)
        else:
            o_left.remove(twin)
            pairs.append((twin, j))
    pairs += list(zip(o_left, n_left))
    for i, j in sorted(pairs, key=lambda p: p[1]):
        out.extend(schema_changes(o_list[i], n_list[j], o_root, n_root, f"{path}.{kw}[{j}]", side, seen))
    # A new alternative lets a reader meet another value, and a writer send
    # one; a new `allOf` member does the opposite.
    widens = kw in ALTERNATIVES
    for j in n_left[len(o_left) :]:
        kind = "breaking" if widens == (side == "reader") else "additive"
        out.append(Change(kind, f"{path}.{kw}[{j}]", "member added"))
    for i in o_left[len(n_left) :]:
        kind = "breaking" if widens == (side == "writer") else "additive"
        out.append(Change(kind, f"{path}.{kw}[{i}]", "member removed"))


def _composition(o: dict, n: dict, o_root, n_root, path, side, seen, out) -> None:
    for kw in (*ALTERNATIVES, "allOf"):
        o_list, n_list = o.get(kw), n.get(kw)
        if o_list is None and n_list is None:
            continue
        if isinstance(o_list, list) and isinstance(n_list, list):
            _members(o_list, n_list, o_root, n_root, path, kw, side, seen, out)
            continue
        # A list set where there was none limits the values; one removed
        # frees them.
        limits = n_list is not None
        kind = "breaking" if limits == (side == "writer") else "additive"
        out.append(Change(kind, f"{path}.{kw}", f"{kw} {'set' if limits else 'removed'}"))
    if _canon(o.get("not")) != _canon(n.get("not")):
        out.append(Change("breaking", f"{path}.not", "`not` changed, and it is not compared"))


def _additional(o: dict, n: dict, o_root, n_root, path, side, seen, out) -> None:
    """`additionalProperties`: whether a member the schema does not list may
    be present, and the schema of such a member."""
    was, now = o.get("additionalProperties", True), n.get("additionalProperties", True)
    if now is False and was is not False:
        kind = "breaking" if side == "writer" else "additive"
        out.append(Change(kind, path, "members it does not list are now refused"))
    elif was is False and now is not False:
        out.append(Change("additive", path, "members it does not list are now allowed"))
    elif (isinstance(was, dict) or isinstance(now, dict)) and _canon(was) != _canon(now):
        out.extend(
            schema_changes(
                {} if was is True else was, {} if now is True else now, o_root, n_root, f"{path}.*", side, seen
            )
        )


def schema_changes(old, new, old_root=None, new_root=None, path="$", side="reader", _seen=None) -> list[Change]:
    """Every change from `old` to `new`, read by `side`: "reader" for a value
    sipnab sends, "writer" for a value a client sends."""
    old_root = old if old_root is None else old_root
    new_root = new if new_root is None else new_root
    seen = frozenset() if _seen is None else _seen
    o, o_refs = _resolve(old, old_root)
    n, n_refs = _resolve(new, new_root)
    if o_refs or n_refs:
        # `seen` holds the reference pairs of this node's ancestors only (a new
        # set per branch), so a pair met again is a cycle and ends here, while
        # two sibling properties that use the same definition are both compared.
        pair = (o_refs[-1:], n_refs[-1:])
        if pair in seen:
            return []
        seen = seen | {pair}
    out: list[Change] = []
    node = _reader if side == "reader" else _writer
    if not (isinstance(o, dict) and isinstance(n, dict)):
        node(o if isinstance(o, dict) else {}, n if isinstance(n, dict) else {}, path, out, old_root, new_root)
        return out
    node(o, n, path, out, old_root, new_root)
    _bounds(o, n, path, side, out)
    _composition(o, n, old_root, new_root, path, side, seen, out)
    _additional(o, n, old_root, new_root, path, side, seen, out)

    o_props = o.get("properties") or {}
    n_props = n.get("properties") or {}
    o_req = set(o.get("required") or [])
    n_req = set(n.get("required") or [])
    for name in sorted(set(o_props) | set(n_props)):
        sub = f"{path}.{name}"
        if name not in n_props:
            out.append(Change("breaking", sub, "property removed"))
            continue
        if name not in o_props:
            if side == "writer" and name in n_req:
                out.append(Change("breaking", sub, "required property added"))
            else:
                out.append(Change("additive", sub, "property added"))
            continue
        if side == "reader" and name in o_req and name not in n_req:
            out.append(Change("breaking", sub, "no longer required, so it may be absent"))
        if side == "writer" and name in n_req and name not in o_req:
            out.append(Change("breaking", sub, "became required"))
        if side == "writer" and name in o_req and name not in n_req:
            out.append(Change("additive", sub, "no longer required"))
        out.extend(schema_changes(o_props[name], n_props[name], old_root, new_root, sub, side, seen))

    if "items" in o and "items" in n:
        out.extend(schema_changes(o["items"], n["items"], old_root, new_root, f"{path}[]", side, seen))
    return out


def _params(item: dict, operation: dict, root: dict) -> dict:
    """The operation's parameters, path-level ones included, keyed (in, name):
    (required, schema)."""
    out = {}
    for p in list(item.get("parameters") or []) + list(operation.get("parameters") or []):
        p = _resolve(p, root)[0]
        out[(p.get("in"), p.get("name"))] = (p.get("in") == "path" or bool(p.get("required")), p.get("schema"))
    return out


def _json_schema(response: dict):
    return ((response.get("content") or {}).get("application/json") or {}).get("schema")


def _body_changes(o_body, n_body, old, new, where, out) -> None:
    """The request body, read by the writer rule: each media type a client
    may send, and its schema."""
    o_body = _resolve(o_body, old)[0] if o_body is not None else None
    n_body = _resolve(n_body, new)[0] if n_body is not None else None
    if o_body is None and n_body is None:
        return
    if n_body is None:
        out.append(Change("breaking", where, "request body removed"))
        return
    if n_body.get("required") and not (o_body or {}).get("required"):
        out.append(Change("breaking", where, "request body became required"))
    if o_body is None:
        if not n_body.get("required"):
            out.append(Change("additive", where, "request body added"))
        return
    o_m, n_m = o_body.get("content") or {}, n_body.get("content") or {}
    for media in sorted(set(o_m) | set(n_m)):
        mwhere = f"{where} body {media}"
        if media not in n_m:
            out.append(Change("breaking", mwhere, "request media type removed"))
        elif media not in o_m:
            out.append(Change("additive", mwhere, "request media type added"))
        elif "schema" in o_m[media] and "schema" in n_m[media]:
            out.extend(schema_changes(o_m[media]["schema"], n_m[media]["schema"], old, new, f"{mwhere} $", "writer"))


def openapi_changes(old: dict, new: dict) -> list[Change]:
    """Every change from `old` to `new`, read as the API a client calls."""
    for d in (old, new):
        if not isinstance(d, dict) or not isinstance(d.get("paths"), dict):
            raise ContractError("an OpenAPI document has no `paths` object")
    out: list[Change] = []

    def ops(d):
        return {(m.upper(), p): (item, item[m]) for p, item in d["paths"].items() for m in METHODS if m in item}

    o_ops, n_ops = ops(old), ops(new)
    for key in sorted(set(o_ops) | set(n_ops), key=lambda k: (k[1], k[0])):
        where = f"{key[0]} {key[1]}"
        if key not in n_ops:
            out.append(Change("breaking", where, "operation removed"))
            continue
        if key not in o_ops:
            out.append(Change("additive", where, "operation added"))
            continue
        (o_item, o_op), (n_item, n_op) = o_ops[key], n_ops[key]
        o_par, n_par = _params(o_item, o_op, old), _params(n_item, n_op, new)
        for pk in sorted(set(o_par) | set(n_par), key=lambda k: (str(k[0]), str(k[1]))):
            pwhere = f"{where} {pk[0]} {pk[1]}"
            if pk not in n_par:
                out.append(Change("breaking", pwhere, "parameter removed"))
            elif pk not in o_par:
                required = n_par[pk][0]
                kind = "breaking" if required else "additive"
                out.append(Change(kind, pwhere, "required parameter added" if required else "parameter added"))
            else:
                if n_par[pk][0] and not o_par[pk][0]:
                    out.append(Change("breaking", pwhere, "parameter became required"))
                o_s, n_s = o_par[pk][1], n_par[pk][1]
                if o_s is not None and n_s is not None:
                    out.extend(schema_changes(o_s, n_s, old, new, f"{pwhere} $", "writer"))
        _body_changes(o_op.get("requestBody"), n_op.get("requestBody"), old, new, where, out)
        o_res, n_res = o_op.get("responses") or {}, n_op.get("responses") or {}
        for status in sorted(o_res):
            if status not in n_res:
                out.append(Change("breaking", f"{where} {status}", "response removed"))
                continue
            o_s = _json_schema(_resolve(o_res[status], old)[0])
            n_s = _json_schema(_resolve(n_res[status], new)[0])
            if o_s is not None and n_s is not None:
                out.extend(schema_changes(o_s, n_s, old, new, f"{where} {status} $"))
            elif o_s is not None:
                out.append(Change("breaking", f"{where} {status}", "JSON body removed"))
        for status in sorted(set(n_res) - set(o_res)):
            out.append(Change("additive", f"{where} {status}", "response added"))
    return out


def _cli_snapshot(d) -> None:
    """Refuses `d` unless it has the shape tests/contract_snapshot_test.rs
    writes to tests/contract/cli.json."""
    if not isinstance(d, dict) or not isinstance(d.get("commands"), dict):
        raise ContractError("a command line snapshot has no `commands` object")
    if not isinstance(d.get("exit_codes"), dict):
        raise ContractError("a command line snapshot has no `exit_codes` object")
    for name, command in d["commands"].items():
        if not (
            isinstance(command, dict)
            and isinstance(command.get("flags"), dict)
            and isinstance(command.get("arguments"), list)
        ):
            raise ContractError(f"command {name!r} of a command line snapshot has no `flags` or `arguments`")


def _value_changes(o: dict, n: dict, where: str, out: list) -> None:
    """What a flag's or an argument's value accepts, by the writer rule: its
    default, its listed values, its environment variable, and whether it may
    be repeated."""
    if o.get("default") is not None:
        if n.get("default") is None:
            out.append(Change("breaking", where, f"default {o['default']!r} removed"))
        elif n["default"] != o["default"]:
            out.append(Change("breaking", where, f"default changed from {o['default']!r} to {n['default']!r}"))
    elif n.get("default") is not None:
        out.append(Change("additive", where, f"default stated: {n['default']!r}"))
    o_vals, n_vals = o.get("values"), n.get("values")
    if o_vals is None and n_vals is not None:
        out.append(Change("breaking", where, f"now accepts only {n_vals!r}"))
    elif o_vals is not None and n_vals is None:
        out.append(Change("additive", where, "accepts any value"))
    elif o_vals is not None:
        lost = [v for v in o_vals if v not in n_vals]
        more = [v for v in n_vals if v not in o_vals]
        if lost:
            out.append(Change("breaking", where, f"no longer accepts {lost!r}"))
        if more:
            out.append(Change("additive", where, f"accepts more values: {more!r}"))
    o_env, n_env = o.get("env"), n.get("env")
    if o_env is not None and n_env != o_env:
        out.append(Change("breaking", where, f"no longer read from ${o_env}"))
    if n_env is not None and n_env != o_env:
        out.append(Change("additive", where, f"now read from ${n_env}"))
    if o.get("repeated") and not n.get("repeated"):
        out.append(Change("breaking", where, "may no longer be repeated"))
    elif n.get("repeated") and not o.get("repeated"):
        out.append(Change("additive", where, "may now be repeated"))


def _flag_changes(o: dict, n: dict, where: str, out: list) -> None:
    if n.get("required") and not o.get("required"):
        out.append(Change("breaking", where, "became required"))
    elif o.get("required") and not n.get("required"):
        out.append(Change("additive", where, "no longer required"))
    o_short, n_short = o.get("short"), n.get("short")
    if o_short is not None and n_short != o_short:
        out.append(Change("breaking", where, f"short name {o_short} removed"))
    if n_short is not None and n_short != o_short:
        out.append(Change("additive", where, f"short name {n_short} added"))
    o_val, n_val = o.get("value"), n.get("value")
    if o_val is not None and n_val is None:
        out.append(Change("breaking", where, "no longer takes a value"))
    elif o_val is None and n_val is not None:
        out.append(Change("breaking", where, "now takes a value"))
    elif o_val is not None:
        # `[<X>]` is a value that may be left out; the name inside is
        # --help text.
        o_opt, n_opt = o_val.startswith("["), n_val.startswith("[")
        if o_opt and not n_opt:
            out.append(Change("breaking", where, "its value may no longer be left out"))
        elif n_opt and not o_opt:
            out.append(Change("additive", where, "its value may now be left out"))
    _value_changes(o, n, where, out)


def _lead(text) -> str:
    return " ".join(str(text).split()).lower()


def cli_changes(old: dict, new: dict) -> list[Change]:
    """Every change from `old` to `new`, two snapshots of the command line
    (tests/contract/cli.json), read as a script that runs sipnab."""
    for d in (old, new):
        _cli_snapshot(d)
    out: list[Change] = []
    o_cmds, n_cmds = old["commands"], new["commands"]
    for name in sorted(set(o_cmds) | set(n_cmds)):
        if name not in n_cmds:
            out.append(Change("breaking", name, "command removed"))
            continue
        if name not in o_cmds:
            out.append(Change("additive", name, "command added"))
            continue
        o_flags, n_flags = o_cmds[name]["flags"], n_cmds[name]["flags"]
        for f in sorted(set(o_flags) | set(n_flags)):
            where = f"{name} {f}"
            if f not in n_flags:
                out.append(Change("breaking", where, "flag removed"))
            elif f not in o_flags:
                if n_flags[f].get("required"):
                    out.append(Change("breaking", where, "required flag added"))
                else:
                    out.append(Change("additive", where, "flag added"))
            else:
                _flag_changes(o_flags[f], n_flags[f], where, out)
        # An argument is its place on the command line; its name is --help text.
        o_args, n_args = o_cmds[name]["arguments"], n_cmds[name]["arguments"]
        for i in range(max(len(o_args), len(n_args))):
            where = f"{name} <{i + 1}>"
            if i >= len(n_args):
                out.append(Change("breaking", where, "argument removed"))
            elif i >= len(o_args):
                if n_args[i].get("required"):
                    out.append(Change("breaking", where, "required argument added"))
                else:
                    out.append(Change("additive", where, "argument added"))
            else:
                if n_args[i].get("required") and not o_args[i].get("required"):
                    out.append(Change("breaking", where, "became required"))
                elif o_args[i].get("required") and not n_args[i].get("required"):
                    out.append(Change("additive", where, "no longer required"))
                _value_changes(o_args[i], n_args[i], where, out)
    o_codes, n_codes = old["exit_codes"], new["exit_codes"]
    for code in sorted(set(o_codes) | set(n_codes), key=lambda c: (len(c), c)):
        where = f"exit {code}"
        if code not in n_codes:
            out.append(Change("breaking", where, "exit code removed"))
        elif code not in o_codes:
            # A script that tells the codes apart knows only the older ones.
            out.append(Change("breaking", where, "exit code added, which a script for the older release does not know"))
        elif _lead(o_codes[code]) != _lead(n_codes[code]):
            out.append(Change("breaking", where, f"meaning changed from {o_codes[code]!r} to {n_codes[code]!r}"))
    return out


def _config_snapshot(d) -> None:
    """Refuses `d` unless it has the shape tests/contract_snapshot_test.rs
    writes to tests/contract/config.json."""
    if not isinstance(d, dict) or not isinstance(d.get("keys"), dict):
        raise ContractError("a configuration snapshot has no `keys` object")
    if not isinstance(d.get("aliases"), dict):
        raise ContractError("a configuration snapshot has no `aliases` object")
    for name, entry in d["keys"].items():
        if not (isinstance(entry, dict) and isinstance(entry.get("type"), str)):
            raise ContractError(f"key {name!r} of a configuration snapshot has no `type`")


def _literal(default):
    """A default written as one value (one code span, as `65535`), else None:
    a default described in words is documentation, not compared."""
    if isinstance(default, str) and len(default) > 1 and default[0] == default[-1] == "`" and "`" not in default[1:-1]:
        return default[1:-1]
    return None


def config_changes(old: dict, new: dict) -> list[Change]:
    """Every change from `old` to `new`, two snapshots of the configuration
    file (tests/contract/config.json), read as a file written for `old`.
    sipnab loads a file with a key it does not know and ignores that key
    with a warning, so a key that disappears is a setting that silently stops
    acting."""
    for d in (old, new):
        _config_snapshot(d)
    out: list[Change] = []
    o_keys, n_keys = old["keys"], new["keys"]
    o_alias, n_alias = old["aliases"], new["aliases"]
    for name in sorted(set(o_keys) | set(n_keys)):
        if name not in n_keys:
            target = n_alias.get(name)
            if target in n_keys:
                out.append(Change("additive", name, f"renamed to {target}; the old name still reads, with a warning"))
            else:
                out.append(Change("breaking", name, "key removed: a file that sets it loads, and sipnab ignores it"))
            continue
        if name not in o_keys:
            out.append(Change("additive", name, "key added"))
            continue
        o, n = o_keys[name], n_keys[name]
        if o["type"] != n["type"]:
            out.append(Change("breaking", name, f"type changed from {o['type']!r} to {n['type']!r}"))
        was, now = _literal(o.get("default")), _literal(n.get("default"))
        if was is not None and now is not None and was != now:
            out.append(Change("breaking", name, f"default changed from {was} to {now}"))
        elif o.get("default") is None and now is not None:
            out.append(Change("additive", name, f"default stated: {now}"))
    for name in sorted(set(o_alias) - set(n_alias)):
        out.append(Change("breaking", name, f"old name of {o_alias[name]} no longer read"))
    for name in sorted(set(n_alias) & set(o_alias)):
        if n_alias[name] != o_alias[name]:
            out.append(Change("breaking", name, f"now read as {n_alias[name]} where it was read as {o_alias[name]}"))
    return out


HINTS = ("destructive", "idempotent", "open_world", "read_only")
# Each hint's safe value, and what a change away from it and back says. A
# hint a tool does not state is null, which a client reads as unsafe.
SAFE_HINTS = {
    "read_only": (True, "no longer read-only", "now read-only"),
    "destructive": (False, "now destructive", "no longer destructive"),
    "idempotent": (True, "no longer idempotent", "now idempotent"),
    "open_world": (False, "now reaches outside sipnab", "no longer reaches outside sipnab"),
}


def _mcp_snapshot(d) -> None:
    """Refuses `d` unless it has the shape tests/contract_snapshot_test.rs
    writes to tests/contract/mcp.json."""
    if not isinstance(d, dict) or not isinstance(d.get("tools"), dict):
        raise ContractError("an MCP snapshot has no `tools` object")
    for name, tool in d["tools"].items():
        if not (
            isinstance(tool, dict)
            and isinstance(tool.get("arguments"), dict)
            and isinstance(tool.get("hints"), dict)
            and all(tool["hints"].get(h) in (True, False, None) for h in HINTS)
        ):
            raise ContractError(f"tool {name!r} of an MCP snapshot has no `arguments` object or `hints`")


def mcp_changes(old: dict, new: dict) -> list[Change]:
    """Every change from `old` to `new`, two snapshots of the MCP tools
    (tests/contract/mcp.json), read as a client written for `old` that calls
    them: each tool's arguments by the writer rule, its `$ref`s resolved in
    its own schema."""
    for d in (old, new):
        _mcp_snapshot(d)
    out: list[Change] = []
    o_tools, n_tools = old["tools"], new["tools"]
    for name in sorted(set(o_tools) | set(n_tools)):
        if name not in n_tools:
            out.append(Change("breaking", name, "tool removed"))
            continue
        if name not in o_tools:
            out.append(Change("additive", name, "tool added"))
            continue
        o, n = o_tools[name], n_tools[name]
        for hint, (safe, worse, better) in SAFE_HINTS.items():
            was, now = o["hints"].get(hint) == safe, n["hints"].get(hint) == safe
            if was and not now:
                out.append(Change("breaking", name, worse))
            elif now and not was:
                out.append(Change("additive", name, better))
        out.extend(schema_changes(o["arguments"], n["arguments"], o["arguments"], n["arguments"], f"{name} $", "writer"))
    return out


def _metrics_snapshot(d) -> None:
    """Refuses `d` unless it has the shape tests/contract_snapshot_test.rs
    writes to tests/contract/metrics.json."""
    if not isinstance(d, dict) or not isinstance(d.get("metrics"), dict):
        raise ContractError("a metrics snapshot has no `metrics` object")
    for name, family in d["metrics"].items():
        if not (isinstance(family, dict) and isinstance(family.get("type"), str) and isinstance(family.get("labels"), list)):
            raise ContractError(f"metric {name!r} of a metrics snapshot has no `type` or `labels`")


def metrics_changes(old: dict, new: dict) -> list[Change]:
    """Every change from `old` to `new`, two snapshots of the Prometheus
    metric families (tests/contract/metrics.json), read as a dashboard, an
    alert rule or a recording rule written for `old`. A label added changes
    which series a selector matches, so it is breaking too."""
    for d in (old, new):
        _metrics_snapshot(d)
    out: list[Change] = []
    o_m, n_m = old["metrics"], new["metrics"]
    for name in sorted(set(o_m) | set(n_m)):
        if name not in n_m:
            out.append(Change("breaking", name, "metric removed"))
            continue
        if name not in o_m:
            out.append(Change("additive", name, "metric added"))
            continue
        o, n = o_m[name], n_m[name]
        if o["type"] != n["type"]:
            out.append(Change("breaking", name, f"type changed from {o['type']} to {n['type']}"))
        for label in sorted(set(o["labels"]) - set(n["labels"])):
            out.append(Change("breaking", name, f"label {label} removed"))
        for label in sorted(set(n["labels"]) - set(o["labels"])):
            out.append(Change("breaking", name, f"label {label} added, which changes the series a selector matches"))
    return out


# Each --kind, with the function that compares two of its snapshots.
KINDS = {
    "schema": schema_changes,
    "openapi": openapi_changes,
    "cli": cli_changes,
    "config": config_changes,
    "mcp": mcp_changes,
    "metrics": metrics_changes,
}
USAGE = f"usage: contract-diff.py --kind {'|'.join(KINDS)} OLD.json NEW.json | --against REF"

OPENAPI_PATH = "website/static/openapi.json"
SCHEMAS_DIR = "tests/schemas"
SNAPSHOTS_DIR = "tests/contract"
SITE = "https://sipnab.com/"


def _owned_schema(text: str) -> bool:
    """Whether a schema file's text is one sipnab owns: its `$id` is under
    sipnab.com (the IETF vCon schemas are not)."""
    try:
        schema_id = json.loads(text).get("$id", "")
    except (ValueError, AttributeError):
        return False
    return isinstance(schema_id, str) and schema_id.startswith(SITE)


def surfaces(names) -> dict[str, str]:
    """{path: kind} for the surface files among the repository paths
    `names`: openapi.json, each tests/schemas/ schema and each
    tests/contract/ snapshot whose name is a kind."""
    out = {}
    for name in names:
        if name == OPENAPI_PATH:
            out[name] = "openapi"
        elif name.startswith(SCHEMAS_DIR + "/") and name.endswith(".schema.json") and name.count("/") == 2:
            out[name] = "schema"
        elif name.startswith(SNAPSHOTS_DIR + "/") and name.endswith(".json") and name.count("/") == 2:
            kind = name[len(SNAPSHOTS_DIR) + 1 : -len(".json")]
            if kind in KINDS:
                out[name] = kind
    return out


def _git(root, *args) -> tuple[int, str]:
    r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, timeout=120, check=False)
    return r.returncode, r.stdout


def against(ref: str, root) -> int:
    """Compares each surface of the work tree at `root` with the same file at
    `ref`. Returns the exit status: 0, 1 or 2."""
    root = pathlib.Path(root)
    rc, _ = _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    if rc != 0:
        print(f"contract-diff: {ref!r} names no commit; nothing was decided", file=sys.stderr)
        return 2
    rc, listing = _git(root, "ls-tree", "-r", "--name-only", ref, "--", OPENAPI_PATH, SCHEMAS_DIR, SNAPSHOTS_DIR)
    if rc != 0:
        print(f"contract-diff: git could not list the files of {ref}; nothing was decided", file=sys.stderr)
        return 2
    old_paths = surfaces(listing.splitlines())
    new_paths = surfaces(
        p.relative_to(root).as_posix()
        for p in [root / OPENAPI_PATH, *(root / SCHEMAS_DIR).glob("*"), *(root / SNAPSHOTS_DIR).glob("*")]
        if p.is_file()
    )
    total = broken = 0
    try:
        for path in sorted(set(old_paths) | set(new_paths)):
            kind = new_paths.get(path) or old_paths[path]
            new_text = (root / path).read_text(encoding="utf-8") if path in new_paths else None
            old_text = None
            if path in old_paths:
                rc, old_text = _git(root, "show", f"{ref}:{path}")
                if rc != 0:
                    raise ContractError(f"git could not read {path} at {ref}")
            if kind == "schema" and not _owned_schema(new_text if new_text is not None else old_text):
                continue
            if old_text is None:
                print(f"{path}: no baseline at {ref}")
                continue
            if new_text is None:
                changes = [Change("breaking", path, "surface removed")]
            else:
                changes = KINDS[kind](json.loads(old_text), json.loads(new_text))
            for c in changes:
                print(f"{path}: {c.kind} {c.path}: {c.message}")
            total += len(changes)
            broken += sum(c.kind == "breaking" for c in changes)
    except (OSError, ValueError, ContractError) as e:
        print(f"contract-diff: {e}; nothing was decided", file=sys.stderr)
        return 2
    print(f"contract-diff: {total} change(s) against {ref}, {broken} breaking")
    return 1 if broken else 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "--against":
        return against(argv[1], pathlib.Path.cwd())
    if len(argv) != 4 or argv[0] != "--kind" or argv[1] not in KINDS:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        docs = []
        for path in argv[2:]:
            with open(path, encoding="utf-8") as f:
                docs.append(json.load(f))
        changes = KINDS[argv[1]](*docs)
    except (OSError, ValueError, ContractError) as e:
        print(f"contract-diff: {e}; nothing was decided", file=sys.stderr)
        return 2
    for c in changes:
        print(f"{c.kind} {c.path}: {c.message}")
    n = sum(c.kind == "breaking" for c in changes)
    print(f"contract-diff: {len(changes)} change(s), {n} breaking")
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
