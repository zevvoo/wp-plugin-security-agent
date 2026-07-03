# WordPress Plugin Security Analysis Agent

> 🇰🇷 한국어 설명이 먼저 나오고, 아래에 🇺🇸 [English](#-english) 설명이 이어집니다.

---

## 🇰🇷 한국어

워드프레스 플러그인 소스 코드를 위한 **LLM 보조 정적 분석(SAST) 에이전트**입니다.
플러그인 ZIP이나 폴더를 넣으면, 커스텀 Semgrep taint 룰로 요청 기반 취약점을 찾고,
워드프레스 공격 표면(AJAX/REST 진입점, nonce/권한 가드)을 이해한 뒤, LLM 리뷰어 +
RAG 지식베이스로 결과를 검증하고 오탐을 줄이고 교정·패치를 작성해 — Markdown / HTML
보안 리포트로 내놓습니다.

> **설계 철학:** LLM은 정적 분석 증거를 검토하는 *리뷰어*지 **주 스캐너가 아니다.**
> 커스텀 워드프레스 Semgrep 룰이 핵심이고, LLM은 진짜 취약점 확정, 오탐 제거(커스텀
> escaper 래퍼 포함), 영향·수정 설명만 한다.

**상태:** 설계 6단계 모두 완료 + 강화. **90개 테스트 통과.** **실제 CVE 14건** 검증.
탐지는 변수 경유(taint 모드)를 인식하며, 깨끗한 플러그인은 **0건**이 나오도록
조정됨(측정 기반 무노이즈 원칙).

### 탐지 가능 취약점

요청 소스(`$_GET/$_POST/$_COOKIE/$_REQUEST` 또는 REST `$request->get_param`)가
인식된 sink에 닿는 흐름 — 직접 또는 중간 변수 경유:

`SQL 인젝션` · `반사형 XSS` · `경로 조작 / 파일 읽기·쓰기` · `로컬 파일 인클루전` ·
`SSRF (wp_remote_* + cURL)` · `임의 옵션/메타 변경` · `미인증 접근(Missing Authorization)` ·
`OS 명령 인젝션` · `PHP 코드 인젝션` · `객체 인젝션/역직렬화` · `오픈 리다이렉트` ·
`XXE` · `PHP 변수 덮어쓰기` · `동적 콜러블`

못 잡는 경계(저장/DB 소스, 함수 간 흐름, 순수 로직 결함)는 근본 원인·해결법·비용까지
[`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md)에 정리돼 있습니다.

### 파이프라인

```
ZIP/폴더 → 인제스트(zip-slip 방어, 루트 탐지) → 메타데이터 + 파일 분류
  → 정적 분석(Semgrep 워드프레스 taint 룰 + PHPCS/WPCS 교차확인)
  → 워드프레스 문맥(진입점, nonce/권한 가드, 도달성)
  → 정규화 + 교차도구 중복 제거
  → LLM 리뷰(검증 / 오탐 감소 / 설명 / 패치) + RAG 근거
  → Markdown / HTML 리포트   (+ SQLite 이력 & 버전 비교)
```

### 설치

```bash
pip install -e .                 # 코어 (PyYAML만)
pip install -e ".[sast]"         # + semgrep (탐지 엔진)
pip install -e ".[llm-openai]"   # + OpenAI 리뷰어  (또는 ".[llm-anthropic]")
```

외부 도구(선택 — 없으면 우아하게 skip): `semgrep`(코어 엔진), `php` + `phpcs`
(워드프레스 코딩 표준, 교차확인용). LLM 키는 `.env`(gitignore됨)에 넣습니다 —
[`.env.example`](.env.example)를 복사:

```
OPENAI_API_KEY=sk-proj-...
```

### 사용법

```bash
# 정적 분석만 (API 키 불필요)
python -m agent.cli scan path/to/plugin.zip --report --html

# 전체 파이프라인: LLM 검증 + RAG + PHPCS 교차확인
python -m agent.cli scan path/to/plugin.zip --rag --llm-provider openai --html --save

# 스캔 이력 & 버전 비교 (new / fixed / moved)
python -m agent.cli history
python -m agent.cli diff <old_scan_id> <new_scan_id>
```

플래그: `--report [경로]`(Markdown), `--html [경로]`, `--llm`,
`--llm-provider anthropic|openai|mock`, `--rag`, `--save`, `--scan-id <id>`, `--json`.
종료 코드: `0` 깨끗 · `3` HIGH/CRITICAL 있음 · `1`/`2` 오류 (CI 연동).

### 핵심 기법

- **Semgrep taint 모드** — 요청→sink 흐름을 변수 경유로 추적, 워드프레스
  sanitizer/escaper 인식. `focus-metavariable`로 위험 인자를 특정(예:
  `wp_remote_post`의 URL, `update_option`의 옵션 이름).
- **중괄호 정확 PHP 스캐너** — 문자열/주석/heredoc을 구분해, 완전한 AST 없이도 함수
  본문과 가드를 신뢰성 있게 파싱.
- **워드프레스 문맥 층** — AJAX/REST/shortcode 진입점과 가드를 추출. 공개
  엔드포인트에서 **nonce만으로는 권한 인증이 아니다**(권한/로그인 검사만 인정).
- **LLM 리뷰** — finding별 구조화 JSON 판정 + 영향·익스플로잇·패치. OpenAI gpt-4o로
  라이브 검증 완료.
- **무노이즈 원칙** — 모든 룰 변경을 실제 플러그인 코퍼스로 측정, 깨끗한 플러그인이
  0건을 유지할 때만 채택.

### 문서

| 문서 | 내용 |
|------|------|
| [`AGENT_GUIDE.md`](AGENT_GUIDE.md) | 전체 해설 + 용어사전 (모든 워크플로우·모듈·용어를 쉽게 설명, 한국어) |
| [`VULNERABILITY_COVERAGE.md`](VULNERABILITY_COVERAGE.md) | 한눈에: 탐지 클래스, 실제 CVE 매트릭스, 경계 |
| [`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md) | 왜 놓치나, 어떻게 고치나, 한계 |
| [`PROJECT_STATUS.md`](PROJECT_STATUS.md) | 전체 상태, 실제 CVE 검증 결과, 로드맵 |
| [`wordpress-plugin-security-agent-design.md`](wordpress-plugin-security-agent-design.md) | 원본 설계 문서 |

### 개발

```bash
PYTHONPATH="$PWD" python -m pytest -q
```

Semgrep 의존 테스트는 `semgrep` 바이너리가 없으면 자동으로 skip됩니다.

### 라이선스

인가된 보안 테스트·연구·교육 목적으로 제공됩니다.

---

## 🇺🇸 English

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
against **14 real CVEs.** Detection is variable-flow aware (taint mode) and tuned so
clean plugins produce **0 findings** (measured no-noise discipline).

### What it detects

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

### Pipeline

```
ZIP/folder → ingest (zip-slip guard, root detect) → metadata + file classify
  → static analysis (Semgrep WordPress taint rules + PHPCS/WPCS corroboration)
  → WordPress context (entrypoints, nonce/capability guards, reachability)
  → normalize + cross-tool dedup
  → LLM review (validate / reduce FP / explain / patch) + RAG grounding
  → Markdown / HTML report   (+ SQLite history & version diff)
```

### Install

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

### Usage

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

### Techniques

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

### Documentation

| Doc | What's in it |
|-----|--------------|
| [`AGENT_GUIDE.md`](AGENT_GUIDE.md) | Full walkthrough + glossary (every workflow, module, and term explained; Korean) |
| [`VULNERABILITY_COVERAGE.md`](VULNERABILITY_COVERAGE.md) | At-a-glance: detected classes, real-CVE matrix, boundaries |
| [`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md) | Why misses happen, how to fix them, and the limitations |
| [`PROJECT_STATUS.md`](PROJECT_STATUS.md) | Full status, real-CVE validation results, roadmap |
| [`wordpress-plugin-security-agent-design.md`](wordpress-plugin-security-agent-design.md) | Original design doc |

### Project layout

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

### Development

```bash
PYTHONPATH="$PWD" python -m pytest -q
```

Semgrep-dependent tests self-skip when the `semgrep` binary is absent.

### License

Provided for authorized security testing, research, and educational use.
