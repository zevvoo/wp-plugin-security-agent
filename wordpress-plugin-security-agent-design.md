# WordPress Plugin Source Code Security Analysis Agent Design

## 1. Project Goal

Build an LLM-assisted security analysis agent for downloaded WordPress plugin source code.

The agent should:

- Accept a WordPress plugin as a ZIP file, local folder, or GitHub repository.
- Extract and inspect the plugin source code.
- Run WordPress-specific and PHP security static analysis tools.
- Detect vulnerability candidates in the plugin code.
- Use an LLM API to validate, explain, rank, and summarize findings.
- Use a RAG knowledge database to retrieve relevant WordPress security guidance, CWE/OWASP mappings, and patch patterns.
- Store scan results, findings, and reports in a structured database.
- Generate a developer-facing security analysis report with evidence, impact, and remediation guidance.

This system is different from WPScan.

WPScan mainly performs:

- WordPress component identification.
- Known vulnerability database matching.
- Public exposure checks.

This proposed agent performs:

- Source code analysis.
- WordPress-aware static analysis.
- LLM-based finding review.
- RAG-assisted security reasoning.
- Report generation for discovered or suspected code-level vulnerabilities.

## 2. High-Level Architecture

```text
Plugin ZIP / Folder / GitHub URL
        |
        v
[Ingestion Layer]
  - Extract archive
  - Clone or import source
  - Identify plugin root
  - Parse plugin metadata
  - Classify PHP / JS / CSS / README / config files
        |
        v
[Static Analysis Layer]
  - WordPress Plugin Check
  - WordPress Coding Standards
  - PHPCS Security Audit
  - Semgrep PHP rules
  - Custom WordPress Semgrep rules
  - Psalm taint analysis
        |
        v
[WordPress Context Layer]
  - Extract hooks
  - Extract AJAX actions
  - Extract REST routes
  - Extract shortcodes
  - Extract admin pages
  - Detect nonce checks
  - Detect capability checks
  - Detect sanitizers and escapers
        |
        v
[Finding Normalization Layer]
  - Convert tool outputs into one schema
  - Deduplicate findings
  - Link sources, sinks, sanitizers, guards, and entrypoints
  - Assign initial severity and confidence
        |
        +----------------------+
        |                      |
        v                      v
[Finding Database]       [RAG Knowledge Database]
        |                      |
        +----------+-----------+
                   v
[LLM Review Layer]
  - Validate findings
  - Reduce false positives
  - Explain exploitability
  - Adjust severity
  - Generate remediation guidance
  - Suggest safe patch examples
        |
        v
[Report Generator]
  - Markdown report
  - HTML report
  - Optional PDF report
```

## 3. Recommended Tooling

### 3.1 WordPress-Specific Tools

Use these for WordPress plugin quality and security checks.

#### WordPress Plugin Check

Repository:

```text
https://github.com/WordPress/plugin-check/#start-of-content
```

Purpose:

- Checks WordPress plugin compliance and best practices.
- Supports static and runtime-oriented checks.
- Useful for plugin review requirements.
- Not a deep vulnerability research engine, but valuable as a baseline.

#### WordPress Coding Standards

Repository:

```text
https://github.com/WordPress/WordPress-Coding-Standards/#start-of-content
```

Purpose:

- PHP_CodeSniffer rules for WordPress.
- Detects WordPress-specific issues such as:
  - Missing sanitization.
  - Missing escaping.
  - Unsafe superglobal usage.
  - Missing `wp_unslash()`.
  - Coding patterns that can lead to security weaknesses.

#### WordPress VIP Coding Standards

Repository:

```text
https://github.com/Automattic/VIP-Coding-Standards/#start-of-content
```

Purpose:

- Stricter WordPress rules used in high-scale WordPress environments.
- Useful for detecting unsafe or non-scalable plugin patterns.
- Good optional addition after the MVP.

### 3.2 PHP SAST and Security Tools

#### PHPCS Security Audit

Repository:

```text
https://github.com/FloeDesignTechnologies/phpcs-security-audit/#start-of-content
```

Purpose:

- PHP_CodeSniffer-based security audit rules.
- Detects general PHP security weaknesses.
- Complements WordPress Coding Standards.

#### Semgrep

Repository:

```text
https://github.com/semgrep/semgrep/#start-of-content
```

Purpose:

- Fast pattern-based static analysis.
- Supports custom rules.
- Best starting point for WordPress-specific source/sink/sanitizer rules.
- Recommended as a core component of the MVP.

#### Semgrep Rules

Repository:

```text
https://github.com/semgrep/semgrep-rules/#start-of-content
```

Purpose:

- Existing community security rules.
- Can be used as a reference for building WordPress-specific rules.

#### Psalm

Repository:

```text
https://github.com/vimeo/psalm/#start-of-content
```

Purpose:

- PHP static analysis and type analysis.
- Can support taint analysis.
- Useful for source-to-sink tracking.
- Requires WordPress stubs and custom configuration to work well on plugins.

#### CodeQL

Repository:

```text
https://github.com/github/codeql/#start-of-content
```

Purpose:

- Powerful query-based static analysis.
- Supports deeper dataflow analysis.
- Good for advanced versions of the system.
- Not recommended as the first implementation step because custom WordPress modeling is more complex.

## 4. Recommended MVP Tool Stack

Use this stack for the first working version:

```text
Python orchestrator
WordPress Plugin Check
WordPress Coding Standards
PHPCS Security Audit
Semgrep
Custom WordPress Semgrep rules
OpenAI API or another LLM API
SQLite for scan/finding storage
Chroma or FAISS for local RAG
Markdown report output
```

Recommended later upgrade:

```text
PostgreSQL + pgvector
Psalm taint analysis
CodeQL query pack
HTML/PDF reports
Web UI
Multi-plugin batch scanning
```

## 5. Core Components

### 5.1 PluginIngestor

Responsibilities:

- Accept ZIP, folder, or GitHub URL.
- Extract or import source code into an isolated workspace.
- Detect the plugin root.
- Ignore irrelevant directories such as:
  - `.git`
  - `node_modules`
  - `vendor`, unless PHP dependencies should be analyzed
  - build artifacts
  - generated assets

Expected output:

```json
{
  "workspace_path": "/tmp/scans/scan_001/plugin",
  "input_type": "zip",
  "files": [
    "plugin.php",
    "includes/ajax.php",
    "assets/admin.js"
  ]
}
```

### 5.2 PluginMetadataParser

Responsibilities:

- Parse the main plugin file header.
- Extract WordPress plugin metadata.

Example plugin header:

```php
/*
Plugin Name: Example Plugin
Plugin URI: https://example.com
Description: Example description.
Version: 1.2.3
Author: Example Author
Requires PHP: 8.0
Requires at least: 6.0
*/
```

Expected output:

```json
{
  "plugin_name": "Example Plugin",
  "version": "1.2.3",
  "author": "Example Author",
  "requires_php": "8.0",
  "requires_wordpress": "6.0",
  "main_file": "plugin.php"
}
```

### 5.3 EntrypointExtractor

Responsibilities:

- Detect WordPress execution entrypoints.
- Build a map of attack surfaces.

Important entrypoints:

```php
add_action('wp_ajax_my_action', 'handler');
add_action('wp_ajax_nopriv_my_action', 'handler');
register_rest_route('namespace/v1', '/route', [
    'methods' => 'POST',
    'callback' => 'handler',
    'permission_callback' => '__return_true',
]);
add_shortcode('shortcode_name', 'handler');
add_menu_page(...);
add_submenu_page(...);
register_setting(...);
```

Expected output:

```json
{
  "entrypoints": [
    {
      "type": "ajax",
      "hook": "wp_ajax_nopriv_save_settings",
      "callback": "save_settings",
      "file": "includes/ajax.php",
      "line": 12,
      "authenticated": false
    },
    {
      "type": "rest",
      "route": "/plugin/v1/export",
      "callback": "export_data",
      "permission_callback": "__return_true",
      "file": "includes/rest.php",
      "line": 30
    }
  ]
}
```

### 5.4 SecurityToolRunner

Responsibilities:

- Run static analysis tools.
- Capture outputs in JSON or parseable formats.
- Normalize execution errors.
- Store raw tool results for auditability.

Tools to run:

```text
plugin-check
phpcs with WordPress Coding Standards
phpcs with PHPCS Security Audit
semgrep with generic PHP security rules
semgrep with custom WordPress rules
psalm, optional in MVP or v2
codeql, optional in later versions
```

### 5.5 WordPressRulePack

This is a core project asset.

The first version should be implemented with Semgrep because:

- Rules are easy to write and test.
- Results are fast.
- WordPress-specific patterns can be modeled quickly.
- LLM output can later suggest new Semgrep rules.

Initial custom rule categories:

```text
1. Missing AJAX nonce check
2. Missing AJAX capability check
3. Insecure REST API permission_callback
4. Unsanitized superglobal input
5. Unescaped output
6. $wpdb query without prepare
7. Unsafe file operation with user-controlled path
8. Unsafe unserialize
9. SSRF through wp_remote_get or wp_remote_post
10. Arbitrary update_option or update_user_meta without authorization
```

### 5.6 FindingNormalizer

Responsibilities:

- Convert every tool's output into one common schema.
- Deduplicate overlapping findings.
- Link findings to entrypoints and code slices.
- Preserve raw evidence.

Normalized finding schema:

```json
{
  "id": "FIND-001",
  "rule_id": "WP-AJAX-MISSING-NONCE",
  "title": "AJAX handler missing nonce verification",
  "category": "CSRF",
  "severity": "medium",
  "confidence": "medium",
  "file": "includes/ajax.php",
  "line": 42,
  "entrypoint": "wp_ajax_nopriv_save_settings",
  "source": "$_POST['settings']",
  "sink": "update_option()",
  "guards": [],
  "sanitizers": ["sanitize_text_field"],
  "tool": "semgrep",
  "raw_evidence": "..."
}
```

### 5.7 LLMReviewAgent

Responsibilities:

- Review normalized findings.
- Determine whether each finding is likely valid.
- Reduce false positives.
- Explain the vulnerable flow.
- Assign severity and confidence.
- Generate remediation guidance.
- Suggest safe patch patterns.

The LLM should not be the primary scanner.

Correct use:

```text
Static analysis tools generate candidates.
LLM reviews and explains candidates.
RAG provides trusted security context.
Reports are generated from structured validated findings.
```

Incorrect use:

```text
Send the entire plugin to the LLM and ask it to find all vulnerabilities.
Trust LLM conclusions without tool evidence.
Generate exploit code as the primary output.
```

## 6. LLM API Design

### 6.1 Purpose

The LLM API should be used for:

- Finding triage.
- False positive reduction.
- WordPress security reasoning.
- Exploitability assessment.
- Severity adjustment.
- Report writing.
- Patch recommendation.

The LLM should receive:

- Normalized finding.
- Relevant code slice.
- Entrypoint metadata.
- Tool output.
- Retrieved RAG context.

The LLM should not receive:

- The entire plugin source by default.
- Secrets, credentials, API keys, `.env`, or `wp-config.php` values.
- Irrelevant files.

### 6.2 Provider Abstraction

Create a provider abstraction so the system can switch between OpenAI, Anthropic, Gemini, or local models.

Suggested structure:

```text
llm/
  provider.py
  openai_client.py
  prompts/
    triage.md
    exploitability.md
    report_writer.md
    patch_suggester.md
  schemas/
    finding_review.schema.json
    report_section.schema.json
```

### 6.3 Suggested LLM Workflow

```text
Normalized finding
  + Code slice
  + Entrypoint data
  + Static tool evidence
  + RAG security context
        |
        v
LLM Review API
        |
        v
Structured finding review JSON
        |
        v
Finding DB + Report Generator
```

### 6.4 Structured LLM Output

Use structured JSON output instead of free-form text.

Example:

```json
{
  "is_valid_finding": true,
  "confidence": "high",
  "vulnerability_type": "Missing Authorization",
  "severity": "high",
  "cwe": "CWE-862",
  "entrypoint": "wp_ajax_nopriv_export_data",
  "affected_file": "includes/ajax.php",
  "affected_line": 42,
  "evidence": "The handler updates plugin options without current_user_can() or nonce verification.",
  "impact": "Unauthenticated users may modify plugin settings.",
  "exploitability": "Remote unauthenticated exploitation may be possible if the AJAX action is registered with wp_ajax_nopriv.",
  "recommendation": "Add capability and nonce checks before processing input.",
  "patch_summary": "Use check_ajax_referer() and current_user_can('manage_options')."
}
```

### 6.5 LLM Prompt Requirements

The triage prompt should instruct the model to:

- Base conclusions on provided code and tool evidence.
- Avoid inventing vulnerabilities.
- Identify missing guards, sanitizers, and escapers.
- Distinguish sanitization from escaping.
- Distinguish authenticated, unauthenticated, admin-only, and subscriber-level attack surfaces.
- Return structured JSON only.
- Mark uncertain findings as low or medium confidence.
- Include the exact reason a finding is valid or invalid.

## 7. RAG and Database Design

Two database types are needed.

```text
1. Knowledge DB
   Stores security knowledge for retrieval-augmented generation.

2. Finding DB
   Stores scan results, tool outputs, validated findings, and reports.
```

### 7.1 Knowledge DB

Purpose:

- Give the LLM trusted, relevant security context.
- Avoid putting all WordPress security knowledge into every prompt.
- Improve consistency of vulnerability classification and remediation guidance.

Recommended MVP:

```text
Chroma or FAISS
```

Recommended production:

```text
PostgreSQL + pgvector
```

Knowledge to store:

```text
WordPress security documentation
  - Data validation
  - Sanitization
  - Escaping
  - Nonces
  - AJAX security
  - REST API permission_callback
  - Database API and $wpdb->prepare
  - Filesystem API

Vulnerability knowledge
  - XSS
  - SQL Injection
  - CSRF
  - Missing Authorization
  - SSRF
  - Arbitrary File Upload
  - Path Traversal
  - Local File Inclusion
  - Unsafe Deserialization

Rule documentation
  - Semgrep rule explanations
  - PHPCS rule explanations
  - Psalm taint rule explanations

Patch patterns
  - AJAX nonce check example
  - REST permission_callback example
  - Output escaping example
  - $wpdb->prepare example

CWE and OWASP mappings
  - CWE-79 XSS
  - CWE-89 SQL Injection
  - CWE-352 CSRF
  - CWE-862 Missing Authorization
  - CWE-918 SSRF
```

### 7.2 Knowledge Trust Levels

The RAG database should distinguish trusted and untrusted content.

```text
trusted:
  WordPress official docs
  CWE
  OWASP
  Semgrep official rule docs
  WordPress Coding Standards docs

verified:
  Confirmed CVE patch diffs
  Verified vulnerable plugin examples
  Internal test cases

internal:
  Custom rule explanations
  Findings validated by the system
  Analyst-approved reports

untrusted:
  Blog posts
  Random GitHub issues
  Unverified exploit writeups
```

The LLM prompt should prefer `trusted` and `verified` context.

### 7.3 Finding DB

Purpose:

- Store every scan.
- Store raw tool outputs.
- Store normalized findings.
- Store LLM review results.
- Store generated reports.
- Track status over time.

MVP:

```text
SQLite
```

Production:

```text
PostgreSQL
```

Optional production unification:

```text
PostgreSQL + pgvector
```

Suggested tables:

```text
plugins
scans
files
tool_runs
tool_findings
normalized_findings
llm_reviews
reports
rag_documents
rag_chunks
```

Example finding record:

```json
{
  "plugin_name": "example-plugin",
  "plugin_version": "1.2.3",
  "scan_id": "scan_2026_07_01_001",
  "finding_id": "FIND-001",
  "type": "Missing Authorization",
  "severity": "High",
  "confidence": "High",
  "file": "includes/ajax.php",
  "line": 42,
  "entrypoint": "wp_ajax_nopriv_save_settings",
  "source": "$_POST['settings']",
  "sink": "update_option()",
  "guards": [],
  "sanitizers": ["sanitize_text_field"],
  "llm_verdict": "valid",
  "status": "open",
  "report_text": "...",
  "created_at": "2026-07-01T00:00:00Z"
}
```

## 8. WordPress Security Model

### 8.1 Sources

Inputs controlled by users or external systems:

```text
$_GET
$_POST
$_REQUEST
$_COOKIE
$_FILES
REST API request params
AJAX request params
shortcode attributes
block attributes
uploaded file metadata
option values that may be user-controlled
post meta values that may be user-controlled
user meta values that may be user-controlled
```

### 8.2 Sinks

Sensitive operations where unsafe input can cause vulnerabilities:

```text
echo
print
printf
wp_send_json()
wp_send_json_success()
wp_send_json_error()
$wpdb->query()
$wpdb->get_results()
$wpdb->get_var()
$wpdb->get_row()
include
require
file_get_contents()
fopen()
unlink()
copy()
move_uploaded_file()
unserialize()
eval()
assert()
wp_remote_get()
wp_remote_post()
update_option()
update_user_meta()
update_post_meta()
wp_insert_post()
wp_update_post()
```

### 8.3 Sanitizers

Functions that clean input:

```text
sanitize_text_field()
sanitize_textarea_field()
sanitize_email()
sanitize_key()
sanitize_file_name()
absint()
intval()
floatval()
esc_url_raw()
wp_kses()
wp_kses_post()
$wpdb->prepare()
```

### 8.4 Escapers

Functions that make output safe for a specific context:

```text
esc_html()
esc_attr()
esc_url()
esc_js()
esc_textarea()
wp_kses()
wp_kses_post()
```

### 8.5 Authorization and CSRF Guards

Functions or patterns that protect sensitive operations:

```text
current_user_can()
is_user_logged_in()
check_admin_referer()
check_ajax_referer()
wp_verify_nonce()
permission_callback
```

## 9. Initial Vulnerability Categories

Prioritize these vulnerability classes in the first version:

```text
1. Missing Authorization
2. CSRF
3. Reflected XSS
4. Stored XSS
5. SQL Injection
6. Arbitrary File Upload
7. Path Traversal
8. Local File Inclusion
9. SSRF
10. Unsafe Deserialization
11. Sensitive Information Disclosure
12. Arbitrary Option Update
```

## 10. Semgrep and CodeQL Decision

### 10.1 Is a WordPress-Specific Source/Sink/Sanitizer Ruleset Needed?

Yes.

Reason:

- Generic PHP SAST does not fully understand WordPress hooks, AJAX actions, REST routes, shortcodes, nonces, capabilities, sanitization, and escaping conventions.
- WordPress vulnerabilities often depend on framework-specific context.
- A WordPress-aware rule pack is necessary for useful results.

### 10.2 Use Semgrep First

Semgrep is recommended for the MVP because:

- Rule authoring is fast.
- Results are easy to parse.
- It is suitable for pattern-based WordPress vulnerabilities.
- It can be iterated quickly as false positives and false negatives are discovered.

### 10.3 Add CodeQL Later

CodeQL is recommended for v2 or v3 because:

- It supports deeper dataflow analysis.
- It can model complex source-to-sink flows.
- It is better for mature research-grade analysis.

Do not start with CodeQL unless the project already has strong query-writing expertise.

## 11. Report Format

Recommended report structure:

```markdown
# WordPress Plugin Security Analysis Report

## Plugin Summary

- Plugin Name:
- Version:
- Author:
- Files Analyzed:
- Analysis Date:

## Executive Summary

- Critical:
- High:
- Medium:
- Low:

## Findings

### 1. Missing Authorization in AJAX Handler

- Severity:
- Confidence:
- CWE:
- File:
- Line:
- Entrypoint:
- Affected Function:

#### Description

Explain the issue clearly.

#### Evidence

Show the relevant code excerpt and tool evidence.

#### Data Flow

Explain source -> sanitizer/guard -> sink.

#### Impact

Explain what an attacker may be able to do.

#### Exploitability

Describe required privileges and conditions without providing harmful automation.

#### Recommendation

Explain the fix.

#### Suggested Patch

Provide a safe patch example.

## Tool Results

- WordPress Plugin Check:
- WordPress Coding Standards:
- PHPCS Security Audit:
- Semgrep:
- Psalm:

## Limitations

- Static analysis only.
- No runtime verification unless explicitly configured.
- Manual review is recommended for high-impact findings.
```

## 12. Proposed Repository Structure

```text
wp-plugin-security-agent/
  README.md
  pyproject.toml
  config/
    default.yaml
    tools.yaml
  agent/
    __init__.py
    cli.py
    ingestion/
      plugin_ingestor.py
      metadata_parser.py
      file_classifier.py
    analysis/
      tool_runner.py
      phpcs_runner.py
      semgrep_runner.py
      psalm_runner.py
      plugin_check_runner.py
    wordpress/
      entrypoint_extractor.py
      hook_parser.py
      rest_route_parser.py
      ajax_parser.py
      security_model.py
    findings/
      schema.py
      normalizer.py
      deduplicator.py
      severity.py
    llm/
      provider.py
      openai_client.py
      prompts/
        triage.md
        report_writer.md
        patch_suggester.md
      schemas/
        finding_review.schema.json
    rag/
      indexer.py
      retriever.py
      chunker.py
      sources.yaml
    storage/
      db.py
      models.py
      migrations/
    reports/
      markdown.py
      html.py
      templates/
  rules/
    semgrep/
      wordpress-ajax.yml
      wordpress-rest.yml
      wordpress-xss.yml
      wordpress-sqli.yml
      wordpress-files.yml
      wordpress-ssrf.yml
  tests/
    fixtures/
      vulnerable-plugins/
      safe-plugins/
    test_ingestion.py
    test_entrypoints.py
    test_normalizer.py
    test_rules.py
```

## 13. MVP Implementation Plan

### Phase 1: Core Local Scanner

Deliverables:

- CLI accepting a plugin folder or ZIP.
- Plugin metadata parser.
- File classifier.
- Tool runner abstraction.
- WordPressCS and PHPCS Security Audit execution.
- Semgrep execution.
- Raw result storage.

### Phase 2: WordPress Context Extraction

Deliverables:

- AJAX action extraction.
- REST route extraction.
- Shortcode extraction.
- Admin page extraction.
- Basic guard detection:
  - `current_user_can()`
  - `check_ajax_referer()`
  - `wp_verify_nonce()`
  - `permission_callback`

### Phase 3: Custom Semgrep Rules

Deliverables:

- Missing AJAX nonce rule.
- Missing AJAX capability rule.
- Insecure REST permission callback rule.
- Unsanitized superglobal rule.
- Unescaped output rule.
- `$wpdb` query without prepare rule.
- Unsafe file operation rule.
- Unsafe unserialize rule.

### Phase 4: LLM Review

Deliverables:

- LLM provider abstraction.
- OpenAI client implementation or equivalent.
- Structured finding review schema.
- Triage prompt.
- Code slice extraction.
- Finding validation and false-positive reduction.

### Phase 5: RAG Knowledge Base

Deliverables:

- Knowledge document loader.
- Chunker.
- Embedding/indexing pipeline.
- Retriever.
- RAG context injection into LLM review prompt.

### Phase 6: Report Generation

Deliverables:

- Markdown report.
- Executive summary.
- Per-finding details.
- Tool result appendix.
- Limitations section.

## 14. Safety and Scope Constraints

The system should be designed for defensive code review.

Allowed outputs:

- Vulnerability explanations.
- Risk assessments.
- Code locations.
- Defensive remediation.
- Safe patch examples.
- High-level reproduction conditions.

Avoid by default:

- Weaponized exploit scripts.
- Automated exploitation against live sites.
- Credential theft workflows.
- Payloads intended for unauthorized access.

The tool should analyze plugins only when the user has authorization to inspect the code.

## 15. Key Design Decisions

1. Use static analysis tools to produce evidence.
2. Use the LLM as a reviewer, not as the only scanner.
3. Use RAG to provide trusted WordPress security context.
4. Use a Finding DB to preserve scan history and reports.
5. Start with Semgrep custom rules before CodeQL.
6. Add Psalm taint analysis after the MVP.
7. Add CodeQL only after the WordPress security model is stable.
8. Keep reports structured, evidence-based, and reproducible.

## 16. Handoff Summary for Another LLM

Build a Python-based WordPress plugin source code security analysis agent.

The first version should:

- Accept a WordPress plugin ZIP or local folder.
- Parse plugin metadata.
- Run WordPress Plugin Check, WordPress Coding Standards, PHPCS Security Audit, and Semgrep.
- Include a custom Semgrep ruleset for WordPress-specific vulnerabilities.
- Extract WordPress entrypoints such as AJAX actions, REST routes, shortcodes, and admin pages.
- Normalize all tool findings into one JSON schema.
- Use an LLM API to validate findings and generate structured reviews.
- Use a RAG knowledge database for WordPress security docs, CWE/OWASP mappings, rule explanations, and patch patterns.
- Store scans, tool outputs, findings, LLM reviews, and reports.
- Generate a Markdown security report.

Recommended MVP storage:

```text
SQLite for scan/finding data
Chroma or FAISS for RAG
```

Recommended production storage:

```text
PostgreSQL + pgvector
```

Recommended analysis order:

```text
1. Ingest plugin
2. Parse metadata
3. Extract WordPress entrypoints
4. Run static tools
5. Normalize findings
6. Retrieve RAG context
7. Run LLM review
8. Store validated findings
9. Generate report
```

Primary MVP risk:

```text
False positives from static analysis.
```

Mitigation:

```text
Use WordPress context extraction, RAG guidance, and LLM review to validate whether nonce checks, capability checks, sanitizers, escapers, and prepared statements are actually present.
```

