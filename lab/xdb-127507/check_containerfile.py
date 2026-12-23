#!/usr/bin/env python3
"""Compile every inline `python3 -c` snippet in the Containerfile, without building anything.

Why this exists: the arm assertions are shell strings, and in the first version of this lane a
backslash continuation inside a double-quoted argument ate the closing quote of the version literal,
so the image build died 40 seconds in with `SyntaxError: unterminated string literal (detected at
line 1)` - on the remote host, after the context tar was uploaded, once per arm. A quote lost in a
shell string is invisible to every other gate this lane has (the store hash, the app hash, the route
table) because none of them read the Containerfile's *contents*; this one reads them and costs 0.1 s.

Usage:  check_containerfile.py [CONTAINERFILE]     # defaults to the one next to this script
Exit:   0 if every snippet compiles, 1 with the offending snippet and the error otherwise.
"""

from __future__ import annotations

import os
import re
import sys

# `python3 -c "<snippet>"` - the quoted form the Containerfile uses for its arm assertions.
SNIPPET = re.compile(r"""python3 -c[ \t]+(?P<q>["'])((?:(?!(?P=q)|\\)(?:\\.|.))*)(?P=q)""", re.DOTALL)


def snippets(path: str) -> list[str]:
    text = open(path, encoding="utf-8").read()
    # Join shell line continuations first: a RUN spread over lines is one command, and a quoted
    # argument may start on one line and end on the next.
    joined = re.sub(r"\\\n[ \t]*", " ", text)
    return [m.group(2) for m in SNIPPET.finditer(joined)]


def main(argv: list[str]) -> int:
    path = argv[1] if len(argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                      "Containerfile")
    found = snippets(path)
    if not found:
        print(f"check_containerfile: {path} contains no `python3 -c` snippet", file=sys.stderr)
        return 1
    bad = 0
    for i, snippet in enumerate(found, 1):
        try:
            compile(snippet, f"{path}#snippet{i}", "exec")
        except SyntaxError as exc:
            bad += 1
            print(f"FAIL snippet {i} of {len(found)}: {exc.msg}", file=sys.stderr)
            print(f"  {snippet.strip()[:160]}", file=sys.stderr)
    if bad:
        return 1
    print(f"check_containerfile: {len(found)} inline python snippet(s) in {path} compile")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
