"""Index of PHP function definitions across a plugin.

Provides two things the WordPress context layer needs:

  * resolve a callback name (e.g. ``'save_settings'``) to its function body, and
  * answer "which function contains file X, line L?" so a finding can be tied
    to the handler it lives in.

Function bodies are located with brace-accurate scanning (see :mod:`php_text`),
which handles strings, comments, and heredocs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from agent.wordpress.php_text import (
    find_block_end,
    find_matching,
    line_at,
    skip_noncode,
)

_FUNC_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


@dataclass
class FunctionDef:
    name: str
    file: str  # path relative to plugin root
    start_line: int  # line of the `function` keyword
    end_line: int
    body: str  # source text from '{' to matching '}'
    body_start_line: int = 0  # line of the opening '{'

    @property
    def span(self) -> int:
        return self.end_line - self.start_line

    def contains(self, file: str, line: int) -> bool:
        return self.file == file and self.start_line <= line <= self.end_line

    def line_of(self, needle: str) -> int:
        """Absolute line of the first occurrence of ``needle`` in the body."""
        idx = self.body.find(needle)
        if idx == -1:
            return self.body_start_line or self.start_line
        return (self.body_start_line or self.start_line) + self.body.count("\n", 0, idx)


class PhpSourceIndex:
    """Function-definition index built from a set of PHP files."""

    def __init__(self) -> None:
        self.files: dict[str, str] = {}
        self.functions: list[FunctionDef] = []
        self.by_name: dict[str, list[FunctionDef]] = {}

    @classmethod
    def build(cls, root: Path, php_files: list[str]) -> "PhpSourceIndex":
        index = cls()
        for rel in php_files:
            path = root / rel
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            index.files[rel] = text
            for fn in _extract_functions(text, rel):
                index.functions.append(fn)
                index.by_name.setdefault(fn.name, []).append(fn)
        return index

    def containing(self, file: str, line: int) -> FunctionDef | None:
        """Return the innermost function containing ``file:line``."""
        matches = [f for f in self.functions if f.contains(file, line)]
        if not matches:
            return None
        return min(matches, key=lambda f: f.span)

    def body_of(self, func_name: str) -> str | None:
        defs = self.by_name.get(func_name)
        return defs[0].body if defs else None


def _extract_functions(text: str, rel: str) -> list[FunctionDef]:
    out: list[FunctionDef] = []
    n = len(text)
    for m in _FUNC_RE.finditer(text):
        name = m.group(1)
        paren_open = m.end() - 1
        paren_close = find_matching(text, paren_open, "(", ")")
        if paren_close == -1:
            continue

        # After the parameter list, find the body '{' (or ';' for a declaration).
        body_open = None
        j = paren_close + 1
        while j < n:
            k = skip_noncode(text, j)
            if k != j:
                j = k
                continue
            c = text[j]
            if c == "{":
                body_open = j
                break
            if c == ";":  # interface/abstract method: no body
                break
            j += 1

        if body_open is None:
            continue
        body_end = find_block_end(text, body_open)
        if body_end == -1:
            continue

        out.append(
            FunctionDef(
                name=name,
                file=rel,
                start_line=line_at(text, m.start()),
                end_line=line_at(text, body_end - 1),
                body=text[body_open:body_end],
                body_start_line=line_at(text, body_open),
            )
        )
    return out
