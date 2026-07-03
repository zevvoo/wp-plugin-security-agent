"""Deduplicate normalized findings.

Two passes:
  1. Exact fingerprint (rule + file + line + tool) — collapse re-runs.
  2. Cross-tool corroboration — when *different* tools flag the same
     (file, line, category), keep the strongest finding and record the other
     tools in ``raw_evidence['also_detected_by']`` instead of listing a
     duplicate. Same-tool findings at one location are left intact (they may be
     distinct rules).
"""

from __future__ import annotations

from agent.findings.schema import Confidence, Finding

_CONFIDENCE_RANK = {Confidence.HIGH: 2, Confidence.MEDIUM: 1, Confidence.LOW: 0}


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Collapse duplicate + cross-tool findings, preferring the strongest."""
    # Pass 1: exact fingerprint.
    best: dict[str, Finding] = {}
    for finding in findings:
        existing = best.get(finding.id)
        if existing is None or _stronger(finding, existing):
            best[finding.id] = finding

    ordered = sorted(
        best.values(),
        key=lambda f: (-f.severity.rank, -_CONFIDENCE_RANK[f.confidence], f.location.file, f.location.line),
    )

    # Pass 2: cross-tool merge by (file, line, category).
    representative: dict[tuple, Finding] = {}
    kept: list[Finding] = []
    for f in ordered:
        key = (f.location.file, f.location.line, f.category)
        rep = representative.get(key)
        if rep is not None and rep.tool != f.tool:
            tools = set(rep.raw_evidence.get("also_detected_by", []))
            tools.add(f.tool.value)
            rep.raw_evidence["also_detected_by"] = sorted(tools)
            continue  # merged into the stronger representative
        representative.setdefault(key, f)
        kept.append(f)
    return kept


def _stronger(a: Finding, b: Finding) -> bool:
    if a.severity.rank != b.severity.rank:
        return a.severity.rank > b.severity.rank
    return _CONFIDENCE_RANK[a.confidence] > _CONFIDENCE_RANK[b.confidence]
