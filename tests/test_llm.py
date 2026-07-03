"""Tests for the LLM review layer (provider abstraction + review agent)."""

from __future__ import annotations

from pathlib import Path

from agent.config import Config
from agent.findings.schema import (
    Category,
    Confidence,
    Finding,
    Location,
    Severity,
    ToolName,
)
from agent.llm.code_slice import extract_slice
from agent.llm.provider import MockProvider, build_provider, load_schema
from agent.llm.review_agent import LLMReviewAgent


def _config(**llm) -> Config:
    cfg = Config.load()
    cfg.default.setdefault("llm", {}).update(llm)
    return cfg


def _finding(sev=Severity.HIGH, cat=Category.SQL_INJECTION, line=5):
    return Finding(
        rule_id="r1",
        title="t",
        category=cat,
        severity=sev,
        confidence=Confidence.MEDIUM,
        location=Location(file="main.php", line=line),
        tool=ToolName.SEMGREP,
        message="something unsafe",
    )


def test_mock_provider_returns_schema_valid_review():
    schema = load_schema("finding_review.schema.json")
    result = MockProvider().review("sys", "user", schema)
    for key in schema["required"]:
        assert key in result
    assert result["is_valid_finding"] is True


def test_build_provider_mock():
    provider = build_provider(_config(provider="mock"))
    assert isinstance(provider, MockProvider)
    assert provider.is_available()


def test_build_provider_openai():
    from agent.llm.openai_client import OpenAIProvider

    provider = build_provider(_config(provider="openai", openai_model="gpt-4o"))
    assert isinstance(provider, OpenAIProvider)
    assert provider.model == "gpt-4o"
    # is_available requires the openai SDK AND an OPENAI_API_KEY; absent here.
    assert isinstance(provider.is_available(), bool)


def test_build_provider_anthropic():
    from agent.llm.anthropic_client import AnthropicProvider

    provider = build_provider(_config(provider="anthropic"))
    assert isinstance(provider, AnthropicProvider)
    assert provider.model == "claude-opus-4-8"


def test_review_agent_accepts_and_enriches(tmp_path):
    (tmp_path / "main.php").write_text("<?php\n" + "\n".join(str(i) for i in range(20)))
    finding = _finding()

    def responder(_user: str) -> dict:
        return {
            "is_valid_finding": True,
            "confidence": "high",
            "vulnerability_type": "SQL Injection",
            "severity": "critical",
            "cwe": "CWE-89",
            "reason": "tainted input reaches the query",
            "evidence": "concatenated $_GET",
            "impact": "database compromise",
            "exploitability": "unauthenticated",
            "recommendation": "use prepare()",
            "patch_summary": "$wpdb->prepare(...)",
        }

    agent = LLMReviewAgent(MockProvider(responder), _config(provider="mock"))
    warnings = agent.review([finding], tmp_path, [])

    assert any("completed on 1" in w for w in warnings)
    assert finding.review is not None
    assert finding.severity is Severity.CRITICAL  # adopted from the LLM
    assert finding.confidence is Confidence.HIGH


def test_review_agent_downgrades_false_positive(tmp_path):
    (tmp_path / "main.php").write_text("<?php\n" + "\n".join(str(i) for i in range(20)))
    finding = _finding(sev=Severity.HIGH)

    def responder(_user: str) -> dict:
        r = MockProvider().review("", "", {})
        r["is_valid_finding"] = False
        r["reason"] = "nonce and capability checks are present"
        return r

    agent = LLMReviewAgent(MockProvider(responder), _config(provider="mock"))
    agent.review([finding], tmp_path, [])

    assert finding.severity is Severity.LOW
    assert finding.confidence is Confidence.LOW
    assert any("false positive" in r.lower() for r in finding.raw_evidence["context_adjustment"])


def test_review_agent_respects_min_severity_and_cap(tmp_path):
    (tmp_path / "main.php").write_text("<?php\n" + "\n".join(str(i) for i in range(20)))
    findings = [
        _finding(sev=Severity.LOW),
        _finding(sev=Severity.HIGH, line=6),
        _finding(sev=Severity.MEDIUM, line=7),
    ]
    agent = LLMReviewAgent(MockProvider(), _config(provider="mock", min_severity="medium", max_findings=1))
    agent.review(findings, tmp_path, [])

    reviewed = [f for f in findings if f.review is not None]
    assert len(reviewed) == 1  # capped to 1
    # The HIGH finding (index 1) is chosen first; LOW (below min) and the capped
    # MEDIUM are left unreviewed.
    assert findings[1].review is not None
    assert findings[0].review is None  # LOW is below min_severity
    assert findings[2].review is None  # MEDIUM exists but is beyond the cap


def test_prompt_includes_referenced_helper(tmp_path):
    """A plugin-defined helper called on the finding line is added to the prompt."""
    from agent.wordpress.php_index import PhpSourceIndex

    php = (
        "<?php\n"
        "function lz_htmlizer($s) {\n"
        "    return htmlentities($s, ENT_QUOTES);\n"
        "}\n"
        "function vd_render() {\n"
        "    echo lz_htmlizer($_POST['msg']);\n"  # line 6
        "}\n"
    )
    (tmp_path / "main.php").write_text(php)
    index = PhpSourceIndex.build(tmp_path, ["main.php"])

    finding = _finding(cat=Category.REFLECTED_XSS, line=6)
    agent = LLMReviewAgent(MockProvider(), _config(provider="mock"))
    prompt = agent._build_prompt(finding, tmp_path, 3, index)

    assert "Referenced helper functions" in prompt
    assert "lz_htmlizer()" in prompt
    assert "htmlentities" in prompt  # the helper body is included
    # The enclosing function itself is not re-included as a "helper".
    assert prompt.count("function vd_render") <= 1


def test_code_slice_marks_line(tmp_path):
    (tmp_path / "f.php").write_text("\n".join(f"line{i}" for i in range(1, 11)))
    text = extract_slice(tmp_path, "f.php", 5, context=2)
    assert ">>" in text
    assert "line5" in text


def test_code_slice_asymmetric_context_shows_source_above_sink(tmp_path):
    """More lines BEFORE the sink so a distant taint source stays visible
    (regression for the LLM-blind-past-slice miss, PROJECT_STATUS §6.4)."""
    (tmp_path / "f.php").write_text("\n".join(f"line{i}" for i in range(1, 41)))
    # sink at line 30; source-style assignment 12 lines above (line 18)
    text = extract_slice(tmp_path, "f.php", 30, context=4, context_before=20)
    assert "line18" in text  # visible thanks to the wide "before" window (starts at 10)
    assert "line9" not in text  # bounded: line 9 (above the 20-line window) excluded
    assert "line34" in text and "line35" not in text  # "after" stays tight (4)
