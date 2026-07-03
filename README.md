# WordPress Plugin Security Analysis Agent

워드프레스 플러그인 소스 코드를 위한 LLM 보조 정적 분석(SAST) 에이전트
· LLM-assisted static analysis for WordPress plugin source code

**[한국어](#한국어) · [English](#english)**

---

## 한국어

플러그인 ZIP이나 폴더를 넣으면, 커스텀 Semgrep taint 룰로 요청 기반 취약점을 찾고,
워드프레스 공격 표면(AJAX/REST 진입점, nonce·권한 가드)을 이해한 뒤, LLM 리뷰어와
RAG 지식베이스로 결과를 검증하고 오탐을 줄이며 교정·패치까지 작성해
**Markdown / HTML 보안 리포트**로 내놓습니다.

> **설계 철학** — LLM은 정적 분석 증거를 검토하는 *리뷰어*이지, 주 스캐너가
> 아닙니다. 탐지는 커스텀 워드프레스 Semgrep 룰이 담당하고, LLM은 진짜 취약점
> 확정 · 오탐 제거(커스텀 escaper 래퍼 포함) · 영향과 수정 설명만 맡습니다.

**현재 상태**

- 설계 6단계 모두 완료 및 강화
- 테스트 90개 통과
- 실제 CVE 14건으로 검증
- 변수 경유(taint 모드) 인식 · 깨끗한 플러그인은 0건 (측정 기반 무노이즈 원칙)

### 탐지하는 취약점

요청 소스(`$_GET` / `$_POST` / `$_COOKIE` / `$_REQUEST`, 또는 REST
`$request->get_param`)가 위험 지점(sink)에 닿는 흐름을 — 직접이든 중간 변수를
거치든 — 추적합니다.

- SQL 인젝션
- 반사형 XSS
- 경로 조작 / 파일 읽기 · 쓰기
- 로컬 파일 인클루전(LFI)
- SSRF (`wp_remote_*` 및 cURL)
- 임의 옵션 · 메타 변경
- 미인증 접근 (Missing Authorization)
- OS 명령 인젝션
- PHP 코드 인젝션
- 객체 인젝션 / 역직렬화
- 오픈 리다이렉트
- XXE
- PHP 변수 덮어쓰기
- 동적 콜러블

못 잡는 경계(저장·DB 소스, 함수 간 흐름, 순수 로직 결함)는 근본 원인 · 해결법 ·
비용까지 [`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md)에 정리돼 있습니다.

### 동작 흐름

```
ZIP·폴더
  → 인제스트 (zip-slip 방어, 루트 탐지)
  → 메타데이터 + 파일 분류
  → 정적 분석 (Semgrep 워드프레스 taint 룰 + PHPCS/WPCS 교차확인)
  → 워드프레스 문맥 (진입점, nonce·권한 가드, 도달성)
  → 정규화 + 교차도구 중복 제거
  → LLM 리뷰 (검증 · 오탐 감소 · 설명 · 패치) + RAG 근거
  → Markdown / HTML 리포트   (+ SQLite 이력 · 버전 비교)
```

### 설치

```bash
pip install -e .                 # 코어 (PyYAML만)
pip install -e ".[sast]"         # + semgrep (탐지 엔진)
pip install -e ".[llm-openai]"   # + OpenAI 리뷰어  (또는 ".[llm-anthropic]")
```

외부 도구는 선택이며, 없으면 해당 단계를 건너뜁니다 — `semgrep`(코어 엔진),
`php` + `phpcs`(워드프레스 코딩 표준, 교차확인용).

LLM 키는 `.env` 파일에 넣습니다(gitignore 처리됨). [`.env.example`](.env.example)를
복사해서 채우세요.

```
OPENAI_API_KEY=sk-proj-...
```

### 사용법

```bash
# 정적 분석만 (API 키 불필요)
python -m agent.cli scan path/to/plugin.zip --report --html

# 전체 파이프라인 (LLM 검증 + RAG + PHPCS 교차확인)
python -m agent.cli scan path/to/plugin.zip --rag --llm-provider openai --html --save

# 스캔 이력 및 버전 비교 (new / fixed / moved)
python -m agent.cli history
python -m agent.cli diff <old_scan_id> <new_scan_id>
```

**플래그** — `--report [경로]`(Markdown), `--html [경로]`, `--llm`,
`--llm-provider anthropic|openai|mock`, `--rag`, `--save`, `--scan-id <id>`, `--json`

**종료 코드** — `0` 깨끗 · `3` HIGH/CRITICAL 있음 · `1`·`2` 오류 (CI 연동)

### 핵심 기법

- **Semgrep taint 모드** — 요청에서 sink까지의 흐름을 변수 경유로 추적하고,
  워드프레스 sanitizer·escaper를 인식합니다. `focus-metavariable`로 위험 인자만
  특정합니다(예: `wp_remote_post`의 URL, `update_option`의 옵션 이름).
- **중괄호 정확 PHP 스캐너** — 문자열·주석·heredoc을 구분해, 완전한 AST 없이도 함수
  본문과 가드를 안정적으로 파싱합니다.
- **워드프레스 문맥 층** — AJAX·REST·shortcode 진입점과 가드를 추출합니다. 공개
  엔드포인트에서 nonce만으로는 권한 인증이 되지 않습니다(권한·로그인 검사만 인정).
- **LLM 리뷰** — finding별로 구조화된 JSON 판정과 영향·익스플로잇·패치를 만듭니다.
  OpenAI gpt-4o로 라이브 검증을 마쳤습니다.
- **무노이즈 원칙** — 모든 룰 변경을 실제 플러그인 코퍼스로 측정해, 깨끗한
  플러그인이 0건을 유지할 때만 채택합니다.

### 문서

| 문서 | 내용 |
|------|------|
| [`AGENT_GUIDE.md`](AGENT_GUIDE.md) | 전체 해설과 용어 사전 (모든 워크플로우·모듈·용어를 쉽게 설명) |
| [`VULNERABILITY_COVERAGE.md`](VULNERABILITY_COVERAGE.md) | 한눈에 보는 탐지 클래스, 실제 CVE 매트릭스, 경계 |
| [`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md) | 왜 놓치는가, 어떻게 고치는가, 한계 |
| [`PROJECT_STATUS.md`](PROJECT_STATUS.md) | 전체 상태, 실제 CVE 검증 결과, 로드맵 |
| [`wordpress-plugin-security-agent-design.md`](wordpress-plugin-security-agent-design.md) | 원본 설계 문서 |

### 개발

```bash
PYTHONPATH="$PWD" python -m pytest -q
```

Semgrep에 의존하는 테스트는 `semgrep` 바이너리가 없으면 자동으로 건너뜁니다.

### 라이선스

인가된 보안 테스트 · 연구 · 교육 목적으로 제공됩니다.

---

## English

Point it at a plugin ZIP or folder: it finds request-sourced vulnerabilities with
custom Semgrep taint rules, understands the WordPress attack surface (AJAX/REST
entrypoints, nonce/capability guards), then uses an LLM reviewer and a RAG
knowledge base to validate findings, cut false positives, and write remediation and
patches — delivered as a **Markdown / HTML security report**.

> **Design principle** — the LLM is a *reviewer* of static-analysis evidence, not
> the primary scanner. Custom WordPress Semgrep rules do the detection; the LLM
> confirms true positives, clears false positives (including custom escaper
> wrappers), and explains impact and fixes.

**Status**

- All 6 design phases complete and hardened
- 90 tests passing
- Validated against 14 real CVEs
- Variable-flow aware (taint mode); clean plugins produce 0 findings (measured
  no-noise discipline)

### What it detects

Request-sourced (`$_GET` / `$_POST` / `$_COOKIE` / `$_REQUEST`, or REST
`$request->get_param`) flows reaching a recognized sink — directly or through
intermediate variables.

- SQL Injection
- Reflected XSS
- Path Traversal / File Read / File Write
- Local File Inclusion (LFI)
- SSRF (`wp_remote_*` and cURL)
- Arbitrary Option / Meta Update
- Missing Authorization (unauthenticated endpoints)
- OS Command Injection
- PHP Code Injection
- Object Injection / Unsafe Deserialization
- Open Redirect
- XXE
- PHP Variable Overwrite
- Dynamic callable

Coverage boundaries (stored/DB-sourced flows, interprocedural flows, logic-only
flaws) are explained — with root cause, fix, and cost — in
[`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md).

### Pipeline

```
ZIP/folder
  → ingest (zip-slip guard, root detect)
  → metadata + file classify
  → static analysis (Semgrep WordPress taint rules + PHPCS/WPCS corroboration)
  → WordPress context (entrypoints, nonce/capability guards, reachability)
  → normalize + cross-tool dedup
  → LLM review (validate / reduce FP / explain / patch) + RAG grounding
  → Markdown / HTML report   (+ SQLite history & version diff)
```

### Install

```bash
pip install -e .                 # core (PyYAML only)
pip install -e ".[sast]"         # + semgrep (the detection engine)
pip install -e ".[llm-openai]"   # + OpenAI reviewer  (or ".[llm-anthropic]")
```

External tools are optional; missing ones are skipped — `semgrep` (core engine),
`php` + `phpcs` (WordPress Coding Standards, corroboration).

LLM keys go in a `.env` file (gitignored). Copy [`.env.example`](.env.example) and
fill it in.

```
OPENAI_API_KEY=sk-proj-...
```

### Usage

```bash
# Static analysis only (no API key needed)
python -m agent.cli scan path/to/plugin.zip --report --html

# Full pipeline (LLM validation + RAG + PHPCS corroboration)
python -m agent.cli scan path/to/plugin.zip --rag --llm-provider openai --html --save

# Scan history & version diff (new / fixed / moved)
python -m agent.cli history
python -m agent.cli diff <old_scan_id> <new_scan_id>
```

**Flags** — `--report [path]` (Markdown), `--html [path]`, `--llm`,
`--llm-provider anthropic|openai|mock`, `--rag`, `--save`, `--scan-id <id>`, `--json`

**Exit codes** — `0` clean · `3` HIGH/CRITICAL present · `1`/`2` error (CI-friendly)

### Techniques

- **Semgrep taint mode** — tracks request-to-sink flow through variables, honoring
  WordPress sanitizers/escapers. `focus-metavariable` pins the dangerous argument
  (e.g. the URL in `wp_remote_post`, the option NAME in `update_option`).
- **Brace-accurate PHP scanner** — strings/comments/heredoc aware, so function
  bodies and guards parse reliably without a full AST.
- **WordPress context layer** — extracts AJAX/REST/shortcode entrypoints and their
  guards. A nonce alone does not authorize a public endpoint (only capability/login
  does).
- **LLM review** — per-finding structured JSON verdict with impact, exploitability,
  and a patch. Validated live on OpenAI gpt-4o.
- **No-noise discipline** — every rule change is measured on a real-plugin corpus
  and kept only if clean plugins stay at 0 findings.

### Documentation

| Doc | What's in it |
|-----|--------------|
| [`AGENT_GUIDE.md`](AGENT_GUIDE.md) | Full walkthrough and glossary (every workflow, module, and term explained) |
| [`VULNERABILITY_COVERAGE.md`](VULNERABILITY_COVERAGE.md) | At-a-glance detected classes, real-CVE matrix, boundaries |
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
