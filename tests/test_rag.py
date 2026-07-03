"""Tests for the RAG knowledge base (offline hash embeddings)."""

from __future__ import annotations

from agent.rag.documents import chunk_documents, load_documents
from agent.rag.embeddings import HashEmbeddings, cosine
from agent.rag.retriever import RAGRetriever, build_retriever
from agent.config import Config


def test_knowledge_corpus_loads_and_chunks():
    docs = load_documents()
    assert len(docs) >= 5
    chunks = chunk_documents(docs)
    assert len(chunks) >= len(docs)
    # Frontmatter parsed.
    assert any(d.cwe == "CWE-89" for d in docs)
    assert all(d.trust for d in docs)


def test_hash_embeddings_are_deterministic_and_normalized():
    emb = HashEmbeddings(dim=128)
    v1 = emb.embed("sql injection wpdb prepare")
    v2 = emb.embed("sql injection wpdb prepare")
    assert v1 == v2
    assert abs(sum(x * x for x in v1) ** 0.5 - 1.0) < 1e-6
    # Related text is closer than unrelated text.
    sql = emb.embed("wpdb prepare sql query placeholder")
    xss = emb.embed("escape output esc_html attribute browser")
    assert cosine(v1, sql) > cosine(v1, xss)


def test_retriever_returns_relevant_doc():
    retriever = build_retriever(Config.load())  # hash backend by default
    hits = retriever.retrieve("SQL injection $wpdb query without prepare", k=3)
    assert hits
    titles = " ".join(h.chunk.title for h in hits).lower()
    assert "sql" in titles


def test_retriever_prefers_trusted_and_matches_category():
    retriever = build_retriever(Config.load())
    hits = retriever.retrieve("unauthenticated AJAX nopriv missing capability", k=3)
    assert hits
    cats = " ".join(h.chunk.category for h in hits).lower()
    assert "authorization" in cats or "csrf" in cats


def test_review_agent_injects_rag_context(tmp_path):
    from agent.findings.schema import Category, Confidence, Finding, Location, Severity, ToolName
    from agent.llm.provider import MockProvider
    from agent.llm.review_agent import LLMReviewAgent

    (tmp_path / "main.php").write_text("<?php\n" + "\n".join(str(i) for i in range(20)))
    finding = Finding(
        rule_id="r", title="SQLi", category=Category.SQL_INJECTION,
        severity=Severity.HIGH, confidence=Confidence.MEDIUM,
        location=Location(file="main.php", line=5), tool=ToolName.SEMGREP,
        message="$wpdb query without prepare", cwe="CWE-89",
    )
    retriever = build_retriever(Config.load())
    agent = LLMReviewAgent(MockProvider(), Config.load(), retriever=retriever)
    prompt = agent._build_prompt(finding, tmp_path, 3, None)
    assert "Trusted security context" in prompt
    assert "prepare" in prompt.lower()
