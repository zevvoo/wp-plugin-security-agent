# WordPress Plugin Security Analysis Agent

An **LLM-assisted static analysis (SAST) agent** for WordPress plugin source code.
Point it at a plugin ZIP or folder and it finds request-sourced vulnerabilities
with custom Semgrep taint rules, understands the WordPress attack surface
(AJAX/REST entrypoints, nonce/capability guards), then uses an LLM reviewer +
RAG knowledge base to validate findings, cut false positives, and write
remediation and patches — output as a Markdown / HTML security report.

> **Design principle:** the LLM is a *reviewer* of static-analysis evidence, **not**
> the primary scanner. Custom WordPress Semgrep rules are the core; the LLM confirms
> true positives, clears false positives (including custom escaper wrappers), and
> explains impact + fixes.

**Status:** all 6 design phases complete + hardened. **90 tests passing.** Validated
against **14 real CVEs**. Detection is variable-flow aware (taint mode) and tuned so
clean plugins produce **0 findings** (measured no-noise discipline).

---

## What it detects

Request-sourced (`$_GET/$_POST/$_COOKIE/$_REQUEST` or REST `$request->get_param`)
flows to a recognized sink — directly or through intermediate variables:

`SQL Injection` · `Reflected XSS` · `Path Traversal / File Read / File Write` ·
`Local File Inclusion` · `SSRF (wp_remote_* + cURL)` · `Arbitrary Option / Meta Update` ·
`Missing Authorization (unauthenticated endpoints)` · `OS Command Injection` ·
`PHP Code Injection` · `Object Injection / Unsafe Deserialization` · `Open Redirect` ·
`XXE` · `PHP Variable Overwrite` · `Dynamic callable`

Documented coverage boundaries (stored/DB-sourced flows, interprocedural flows,
logic-only flaws) are explained — with root cause, fix, and cost — in
[`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md).

## Pipeline

```
ZIP/folder → ingest (zip-slip guard, root detect) → metadata + file classify
  → static analysis (Semgrep WordPress taint rules + PHPCS/WPCS corroboration)
  → WordPress context (entrypoints, nonce/capability guards, reachability)
  → normalize + cross-tool dedup
  → LLM review (validate / reduce FP / explain / patch) + RAG grounding
  → Markdown / HTML report   (+ SQLite history & version diff)
```

## Install

```bash
pip install -e .            # core (PyYAML only)
pip install -e ".[sast]"    # + semgrep (the detection engine)
pip install -e ".[llm-openai]"   # + OpenAI reviewer   (or ".[llm-anthropic]")
```

External tools (optional — the agent degrades gracefully if absent):
`semgrep` (core engine), `php` + `phpcs` (WordPress Coding Standards, corroboration).

LLM keys go in a `.env` file (gitignored) — copy [`.env.example`](.env.example):

```
OPENAI_API_KEY=sk-proj-...
```

## Usage

```bash
# Static analysis only (no API key needed)
python -m agent.cli scan path/to/plugin.zip --report --html

# Full pipeline: LLM validation + RAG + PHPCS corroboration
python -m agent.cli scan path/to/plugin.zip --rag --llm-provider openai --html --save

# Scan history & version diff (new / fixed / moved findings)
python -m agent.cli history
python -m agent.cli diff <old_scan_id> <new_scan_id>
```

Flags: `--report [path]` (Markdown), `--html [path]`, `--llm`,
`--llm-provider anthropic|openai|mock`, `--rag`, `--save`, `--scan-id <id>`, `--json`.
Exit codes: `0` clean · `3` HIGH/CRITICAL present · `1`/`2` error (CI-friendly).

## Techniques

- **Semgrep taint mode** — tracks request → sink flow through variables, honoring
  WordPress sanitizers/escapers; `focus-metavariable` pins the dangerous argument
  (e.g. the URL in `wp_remote_post`, the option NAME in `update_option`).
- **Brace-accurate PHP scanner** — strings/comments/heredoc aware, so function bodies
  and guards parse reliably without a full AST.
- **WordPress context layer** — extracts AJAX/REST/shortcode entrypoints and their
  guards; a nonce alone does **not** authorize a public endpoint (only
  capability/login does).
- **LLM review** — per-finding structured JSON verdict with impact, exploitability,
  and a patch; validated live on OpenAI gpt-4o.
- **No-noise discipline** — every rule change is measured on a real-plugin corpus and
  kept only if clean plugins stay at 0 findings.

## Documentation

| Doc | What's in it |
|-----|--------------|
| [`AGENT_GUIDE.md`](AGENT_GUIDE.md) | Full walkthrough + glossary (every workflow, module, and term explained; Korean) |
| [`VULNERABILITY_COVERAGE.md`](VULNERABILITY_COVERAGE.md) | At-a-glance: detected classes, real-CVE matrix, boundaries |
| [`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md) | Why misses happen, how to fix them, and the limitations |
| [`PROJECT_STATUS.md`](PROJECT_STATUS.md) | Full status, real-CVE validation results, roadmap |
| [`wordpress-plugin-security-agent-design.md`](wordpress-plugin-security-agent-design.md) | Original design doc |

## Project layout

```
agent/
  cli.py pipeline.py config.py
  ingestion/   plugin_ingestor, metadata_parser, file_classifier
  analysis/    semgrep_runner, phpcs_runner, tool_runner
  wordpress/   php_text, php_index, security_model, entrypoint_extractor, linker
  findings/    schema, deduplicator
  llm/         provider, openai_client, anthropic_client, review_agent, code_slice
  rag/         embeddings, store, retriever, documents, knowledge/*.md
  reports/     markdown, html, knowledge
  storage/     db  (SQLite history + diff)
rules/semgrep/ 12 custom WordPress rule files
tests/         90 tests + vulnerable/safe fixtures
```

## Development

```bash
PYTHONPATH="$PWD" python -m pytest -q
```

Semgrep-dependent tests self-skip when the `semgrep` binary is absent.

## License

Provided for authorized security testing, research, and educational use.
