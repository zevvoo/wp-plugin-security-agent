"""Low-level text scanning utilities for PHP source.

WordPress plugins are PHP, but the MVP intentionally avoids a full PHP parser
dependency. These helpers give us just enough structural awareness to:

  * match braces/parentheses while skipping strings, comments, and heredocs,
  * split a call's argument list on top-level commas,
  * locate a call's argument list and body reliably.

This is regex-assisted but *brace-accurate*, which is far more robust than
plain regex for detecting function bodies and nested arrays.
"""

from __future__ import annotations

import re
from typing import Iterator

_HEREDOC_START = re.compile(r"<<<[ \t]*([\"']?)([A-Za-z_][A-Za-z0-9_]*)\1[ \t]*\r?\n")


def _skip_string(text: str, i: int) -> int:
    """Given ``text[i]`` is a quote, return the index just past the string."""
    quote = text[i]
    n = len(text)
    i += 1
    while i < n:
        c = text[i]
        if c == "\\":  # escape: skip the escaped char
            i += 2
            continue
        if c == quote:
            return i + 1
        i += 1
    return n


def _skip_to_eol(text: str, i: int) -> int:
    nl = text.find("\n", i)
    return nl if nl != -1 else len(text)


def _skip_heredoc(text: str, i: int) -> int:
    m = _HEREDOC_START.match(text, i)
    if not m:
        return i + 3
    label = m.group(2)
    closer = re.compile(r"\n[ \t]*" + re.escape(label) + r"\b")
    found = closer.search(text, m.end() - 1)
    return found.end() if found else len(text)


def skip_noncode(text: str, i: int) -> int:
    """If ``text[i]`` begins a string/comment/heredoc, return the index past it.

    Otherwise return ``i`` unchanged (the character is real code). Callers use
    the "returned index changed?" signal to skip non-code regions.
    """
    c = text[i]
    n = len(text)
    if c in "'\"":
        return _skip_string(text, i)
    if c == "/" and i + 1 < n:
        if text[i + 1] == "/":
            return _skip_to_eol(text, i)
        if text[i + 1] == "*":
            end = text.find("*/", i + 2)
            return (end + 2) if end != -1 else n
    if c == "#":
        # PHP 8 attributes are `#[...]`, not comments.
        if i + 1 < n and text[i + 1] == "[":
            return i
        return _skip_to_eol(text, i)
    if c == "<" and text.startswith("<<<", i):
        return _skip_heredoc(text, i)
    return i


def find_matching(text: str, i: int, open_c: str, close_c: str) -> int:
    """Return the index of the ``close_c`` matching the ``open_c`` at ``i``.

    ``text[i]`` must be ``open_c``. Returns -1 if unbalanced.
    """
    depth = 0
    n = len(text)
    while i < n:
        j = skip_noncode(text, i)
        if j != i:
            i = j
            continue
        c = text[i]
        if c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def find_block_end(text: str, i: int) -> int:
    """Return the index just past the ``}`` matching the ``{`` at ``i``."""
    close = find_matching(text, i, "{", "}")
    return close + 1 if close != -1 else -1


def split_top_level_args(args_text: str) -> list[str]:
    """Split a call's inner argument text on commas at bracket depth 0."""
    if not args_text.strip():
        return []
    args: list[str] = []
    depth = 0
    start = 0
    i = 0
    n = len(args_text)
    while i < n:
        j = skip_noncode(args_text, i)
        if j != i:
            i = j
            continue
        c = args_text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            args.append(args_text[start:i].strip())
            start = i + 1
        i += 1
    args.append(args_text[start:].strip())
    return args


def iter_calls(text: str, func_name: str) -> Iterator[tuple[int, list[str], int]]:
    """Yield ``(call_start, args, close_paren_index)`` for each call of ``func_name``.

    Uses brace-accurate matching for the argument list so nested arrays and
    closures are captured correctly.
    """
    pat = re.compile(r"\b" + re.escape(func_name) + r"\s*\(")
    for m in pat.finditer(text):
        open_i = m.end() - 1
        close_i = find_matching(text, open_i, "(", ")")
        if close_i == -1:
            continue
        args = split_top_level_args(text[open_i + 1 : close_i])
        yield m.start(), args, close_i


def line_at(text: str, offset: int) -> int:
    """1-based line number of a character offset."""
    return text.count("\n", 0, offset) + 1


def unquote(token: str) -> str:
    """Strip surrounding single/double quotes from a PHP string literal token."""
    t = token.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"":
        return t[1:-1]
    return t
