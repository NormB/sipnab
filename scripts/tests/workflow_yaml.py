# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""Reads the YAML that .github/workflows/ uses, with the standard library.

CI's Python has pytest and nothing else (test_script_imports.py), so the tests
that need a workflow's structure read it here: block mappings and lists, block
scalars, flow lists and mappings, quoted and plain scalars, comments, anchors
and aliases. Every scalar stays a string. What it cannot read is a
WorkflowError, not a guess.
"""

import re


class WorkflowError(ValueError):
    """A line of a form this reader does not know."""


_KEY = re.compile(r"""^("[^"]*"|'[^']*'|[^\s'"\[\]{}#&*!|>%@`-][^:]*?|-[^\s:][^:]*?)\s*:(?:\s+(.*))?$""")
_BLOCK = re.compile(r"^[|>][+-]?$")


def _strip_comment(text):
    quote = None
    for i, c in enumerate(text):
        if quote:
            quote = None if c == quote else quote
        elif c in "'\"" and (i == 0 or text[i - 1] in " [{,("):
            quote = c
        elif c == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
    return text.rstrip()


class _Reader:
    def __init__(self, text):
        self.raw = text.splitlines()
        self.at = 0
        self.anchors = {}

    def peek(self):
        """(indent, content) of the next line that holds something."""
        while self.at < len(self.raw):
            line = self.raw[self.at]
            content = _strip_comment(line.strip())
            if content and content != "---":
                return len(line) - len(line.lstrip(" ")), content
            self.at += 1
        return None

    def node(self, indent):
        """The block at the next line, when it is at least `indent` deep."""
        nxt = self.peek()
        if nxt is None or nxt[0] < indent:
            return None
        return self.sequence(nxt[0]) if nxt[1] == "-" or nxt[1].startswith("- ") else self.mapping(nxt[0])

    def mapping(self, indent, out=None):
        out = {} if out is None else out
        while (nxt := self.peek()) and nxt[0] == indent and not nxt[1].startswith("- "):
            self.at += 1
            self.entry(nxt[1], indent, out)
        if nxt and nxt[0] > indent:
            raise WorkflowError(f"line {self.at + 1}: {nxt[1]!r}")
        return out

    def entry(self, content, indent, out):
        m = _KEY.match(content)
        if not m:
            raise WorkflowError(f"line {self.at}: {content!r}")
        out[m[1].strip("'\"")] = self.value(m[2] or "", indent)

    def sequence(self, indent):
        out = []
        while (nxt := self.peek()) and nxt[0] == indent and (nxt[1] == "-" or nxt[1].startswith("- ")):
            self.at += 1
            rest = nxt[1][1:].strip()
            inner = indent + 1 + (len(nxt[1][1:]) - len(nxt[1][1:].lstrip(" ")))
            if not rest:
                out.append(self.node(indent + 1))
            elif _KEY.match(rest) and rest[0] not in "'\"[{":
                item = {}
                self.entry(rest, inner, item)
                out.append(self.mapping(inner, item))
            else:
                out.append(self.value(rest, indent))
        return out

    def value(self, text, indent):
        if text.startswith("*"):
            return self.anchors[text[1:]]
        name = None
        if text.startswith("&"):
            name, _, text = text[1:].partition(" ")
        if _BLOCK.match(text):
            got = self.scalar_block(indent, text)
        elif text:
            got = self.flow(text)
        else:
            nxt = self.peek()
            # A list may stand at the indent of its key.
            same = nxt and nxt[0] == indent and nxt[1].startswith("- ")
            got = self.sequence(indent) if same else self.node(indent + 1)
        if name:
            self.anchors[name] = got
        return got

    def scalar_block(self, indent, style):
        lines = []
        while self.at < len(self.raw):
            line = self.raw[self.at]
            if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
                break
            lines.append(line)
            self.at += 1
        while lines and not lines[-1].strip():
            lines.pop()
        margin = min((len(x) - len(x.lstrip(" ")) for x in lines if x.strip()), default=0)
        text = [x[margin:] for x in lines]
        joined = "\n".join(text) if style[0] == "|" else re.sub(r"(?<!\n)\n(?!\n)", " ", "\n".join(text))
        return joined + ("" if style.endswith("-") or not lines else "\n")

    def flow(self, text):
        for opening, closing in ("[]", "{}"):
            if text.startswith(opening):
                while not text.endswith(closing):  # a flow value over more lines
                    nxt = self.peek()
                    if nxt is None:
                        raise WorkflowError(f"an open {opening}: {text!r}")
                    self.at += 1
                    text += " " + nxt[1]
                parts = [p.strip() for p in re.findall(r"""(?:'[^']*'|"[^"]*"|[^,'"])+""", text[1:-1]) if p.strip()]
                if opening == "[":
                    return [self.flow(p) for p in parts]
                out = {}
                for p in parts:
                    self.entry(p, 0, out)
                return out
        if len(text) > 1 and text[0] == text[-1] == "'":
            return text[1:-1].replace("''", "'")
        if len(text) > 1 and text[0] == text[-1] == '"':
            return text[1:-1]
        # A plain scalar goes on at a deeper indent.
        return text


def read(text):
    """The document TEXT as dicts, lists and strings."""
    r = _Reader(text)
    got = r.node(0)
    if r.peek() is not None:
        raise WorkflowError(f"line {r.at + 1} is outside the document's mapping")
    return got
