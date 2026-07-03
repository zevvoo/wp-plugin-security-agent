"""Extract a code slice around a finding for the LLM reviewer.

Only the minimal surrounding lines are sent — never the whole plugin — and the
caller is responsible for never passing a secret file (the classifier excludes
those from analysis, so findings never point at them).
"""

from __future__ import annotations

from pathlib import Path


def extract_slice(
    plugin_root: Path,
    rel_file: str,
    line: int,
    context: int = 8,
    context_before: int | None = None,
    context_after: int | None = None,
) -> str:
    """Return a numbered code excerpt around ``line`` (1-based).

    ``context`` sets a symmetric window. ``context_before`` / ``context_after``
    override each side independently — used to show MORE lines *before* the sink,
    because a taint source (e.g. ``$x = $_REQUEST['u'];``) is almost always an
    assignment that precedes the sink. Without enough leading context the reviewer
    can't see the request source the taint engine traced and wrongly dismisses a
    real finding as "insufficient context" (see PROJECT_STATUS §6.4).
    """
    if line <= 0:
        return ""
    before = context if context_before is None else context_before
    after = context if context_after is None else context_after
    path = plugin_root / rel_file
    try:
        rows = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    start = max(1, line - before)
    end = min(len(rows), line + after)
    out = []
    for n in range(start, end + 1):
        marker = ">>" if n == line else "  "
        out.append(f"{marker} {n:>5}: {rows[n - 1]}")
    return "\n".join(out)
